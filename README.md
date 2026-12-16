<p align="center"><img src="docs/assets/nrea-logo.svg" alt="NREA — Protect. Verify. Prove." width="420"></p>

# NREA — Open-source software protection for the AI era

**NREA (No Reverse Engineering Agents)** is a free, local-first, open-source platform that helps developers
find and reduce unintended intellectual-property exposure in release artifacts, harden releases safely,
verify artifact integrity, and **measure** how much proprietary information remains recoverable by human
and AI analysts.

**Protect. Verify. Prove.**

Built for the Fireworks Ultra-fast Buildathon (Dec 14–20, 2026), Indie track, with OpenCode + Fireworks
Nexus Auto (`nexus-fireworks/auto`). See [docs/AI-DISCLOSURE.md](docs/AI-DISCLOSURE.md) and
[docs/NEXUS-LOG.md](docs/NEXUS-LOG.md).

## What it does

```
DISCOVER -> ANALYZE -> PROTECT -> VERIFY -> BENCHMARK -> REPORT
```

- **Exposure scanning** — detects accidentally shipped source files, debug symbols (PDB etc.),
  source maps (including embedded `sourcesContent`), development configs, internal notes, secret-like
  patterns, sensitive metadata, and policy-classified proprietary assets.
- **Reversible release hardening** — stages a protected copy (never edits the original) with dry-run,
  action logs, private symbol/source-map archive, deterministic SHA-256 manifest, and optional
  Ed25519 signature.
- **Integrity verification** — verifies manifests, optional trusted public keys, and detects missing,
  modified, or unexpected files. Produces clear tamper reports.
- **Asset protection workflow** — asset inventory and developer-defined sensitivity classification,
  private archiving of sensitive assets, and signed distribution metadata guidance.
- **Secure architecture advisory** — flags likely client-side entitlement/licensing logic and recommends
  server-authoritative design.
- **NREA AI Shield** — AI-oriented exposure assessment plus a reproducible reconstruction-resistance
  benchmark on first-party synthetic fixtures. It measures **actual recoverability of known information**
  before and after protection (not token amplification), and never uses prompt injection, misleading
  instructions, or analyzer disruption.
- **Reports** — canonical JSON (`schemas/report.schema.json`), SARIF 2.1.0, and a self-contained HTML
  dashboard with findings, actions, before/after, integrity, benchmarks, capabilities, completeness, and
  limitations.
- **Integrations** — .NET MSBuild targets, Unity UPM Editor package (experimental), JavaScript wrapper,
  GitHub Action, and optional external tool detection (gitleaks, syft, osv-scanner, trivy, cosign).

## Quick start

Requirements: Rust 1.80+ (tested with 1.100). Optional: .NET SDK 10 for the .NET demo, Node 20+ for the JS demo.

```sh
cargo build --release -p nrea-cli
# Windows: target\release\nrea.exe ; Linux/macOS: target/release/nrea
nrea --help
nrea doctor
```

### Try the end-to-end demo (real .NET release)

```powershell
powershell -ExecutionPolicy Bypass -File scripts/demo.ps1
```

The script builds the synthetic .NET demo, confirms it works, scans it, plans protection (dry-run),
signs and stages a protected release, confirms the protected app still passes its self-test, verifies
integrity, detects controlled tampering, compares before/after, benchmarks it, and runs the AI Shield
benchmark. It prints the path to the generated HTML dashboard.

### Manual pipeline on any release directory

```sh
nrea init --dir ./nrea-config --profile standard --generate-keys
nrea scan ./release --profile standard --json scan.json --sarif scan.sarif --html scan.html
nrea protect ./release --output ./protected --dry-run
nrea protect ./release --output ./protected --profile hardened --sign-key ./nrea-config/nrea-signing-key.json
nrea verify ./protected --public-key ./nrea-config/nrea-public-key.json
nrea compare ./release ./protected --json compare.json
nrea benchmark ./protected --command "./protected/MyApp.exe --self-test" --runs 5 --json bench.json
nrea sbom ./protected --output sbom.json
nrea ai scan ./release --json ai-scan.json
nrea ai benchmark ./release --protected ./protected --tasks benchmarks/tasks/dotnet-demo.json --json ai.json
nrea report --input scan.json --format html --output dashboard.html --protect protect.json --compare compare.json --verify verify.json --benchmark bench.json --ai ai.json
```

Exit codes: `0` ok, `1` policy/verification gate failed, `2` usage or IO error.

## Measured results (first-party synthetic fixtures, 2026-12-16)

Reproduced by `powershell -ExecutionPolicy Bypass -File scripts/run-benchmarks.ps1`.
Raw JSON: [`benchmarks/raw/`](benchmarks/raw). Dashboards: [`benchmarks/results/`](benchmarks/results).

| Fixture | Files | Bytes | Findings | AI Shield oracle (exposed tasks) | Functional self-test |
|---|---|---|---|---|---|
| generic-release | 12 → 6 | 5,613 → 4,042 | 7 → 0 | 8/8 → 1/8 | not executable (NOT MEASURED) |
| javascript-demo | 8 → 4 | 5,170 → 3,277 | 5 → 0 | 7/7 → 2/7 | `node app.js`: 5/5 passed both, median 89 ms → 79 ms |
| dotnet-demo | 8 → 4 | 190,208 → 175,462 | 7 → 0 | 7/7 → 2/7 | `Nrea.Demo.exe --self-test`: 5/5 passed both, median 76 ms → 76 ms |

**Honest labels:** the AI Shield oracle result is **MEASURED** deterministically (it checks whether known
markers/source files are recoverable from the artifact). LLM task-success and human participant results are
**NOT MEASURED** — the harness exists ([scripts/run-ai-benchmark.py](scripts/run-ai-benchmark.py), human task
pack in [benchmarks/tasks/human-tasks.md](benchmarks/tasks/human-tasks.md)) but no paid model calls or human
sessions were run. Residual exposed tasks are expected runtime material (minified bundle constant,
package/dependency metadata, launcher text, compiled assembly). Peak memory is **NOT MEASURED**.
See [docs/benchmark-methodology.md](docs/benchmark-methodology.md) and [docs/benchmark-results.md](docs/benchmark-results.md).

## Repository layout

```
crates/
  nrea-core/        data model, policy/profiles, bounded filesystem traversal, glob rules
  nrea-scan/        IP-exposure scanner, asset inventory, optional external tool detection
  nrea-integrity/   deterministic SHA-256 manifests, Ed25519 signing, verification
  nrea-protect/     dry-run planning, staged hardening, private archive, action log
  nrea-report/      JSON, SARIF 2.1.0, safe self-contained HTML dashboard
  nrea-benchmark/   compare, functional/performance measurement, AI Shield oracle
  nrea-cli/         the `nrea` command-line interface
integrations/
  dotnet/           MSBuild targets (Nrea.targets)
  unity/            UPM Editor package (experimental, not runtime-verified in Unity)
  javascript/       Node wrapper
  github-actions/   composite action + example workflow
fixtures/           first-party synthetic releases (.NET, JavaScript, generic)
benchmarks/         tasks/, raw evidence, results dashboards
schemas/            versioned JSON Schemas (report, policy, manifest, AI benchmark)
scripts/            demo, benchmark runner, schema validator, optional LLM harness
docs/               threat model, competitive analysis, architecture, support matrix, build log
```

## Protection profiles

| Profile | What it does | What it does not do |
|---|---|---|
| `audit` | Read-only inventory, exposure findings, asset classification, advisory | No file changes, no manifest |
| `standard` | Archives debug symbols/source maps/sensitive assets outside public output, removes shipped source/dev config/internal docs/metadata, writes deterministic manifest (signs if `--sign-key` given) | No binary rewriting; unsigned unless key supplied |
| `hardened` | Standard + requires Ed25519-signed manifest, stricter policy gate (`fail_on: medium`), extra prohibited globs | Requires `--sign-key`; still not an unbypassable boundary |
| `custom` | Developer-defined JSON policy with explicit limits, actions, and compatibility budget | Behavior defined by your policy |

A profile is not "stronger" because it changes more files. Every transformation is logged with purpose,
reversibility, and destination; the original artifact is never modified.

## Platform support (summary)

| Area | Status | Notes |
|---|---|---|
| Generic release directories | Supported | Scan/protect/verify/compare/benchmark/SBOM, tested |
| Windows release artifacts | Supported | Cross-platform Rust code; file-level auditing; no PE rewriting |
| .NET release auditing + MSBuild targets | Supported | Real .NET 10 publish demo passes end-to-end; PDB archived |
| Unity release auditing + Editor package | Experimental | UPM package compiles against API stubs; not verified inside a real Unity Editor |
| JavaScript/TypeScript release auditing | Supported | Fixture with source map, source, dev config, dev notes |
| Electron release auditing | Planned | Directory-level auditing applies; no Electron-specific adapter yet |
| Native executable exposure auditing | Experimental | Metadata/debug-symbol presence only; no disassembly/rewriting |
| Linux/macOS workflows | Experimental | Cross-platform code + CI on Ubuntu; full demo verified on Windows only |
| Unreal, Android, iOS, Java, Kotlin, Swift, Python, Godot | Planned/Unsupported | No platform adapters; no support claims from file extensions |
| Integrity, signing, tamper detection, asset inventory, AI Shield oracle | Supported | Covered by unit/integration tests and raw benchmark evidence |
| External supply-chain tools (gitleaks, syft, osv-scanner, trivy, cosign) | Optional adapters | Detected via `nrea doctor`; missing tools are UNKNOWN/SKIPPED, not clean |

Full capability matrix with acceptance-test links: [docs/support-matrix.md](docs/support-matrix.md).

## Security and limitations

NREA is defensive software for **your own** software or software you are explicitly authorized to test.

- Client-side protection cannot make software impossible to analyze. Anyone with the artifact can observe
  its behavior. NREA reduces accidental exposure, adds tamper evidence, and measures what remains.
- Keep secrets, entitlements, currency, inventory, and authoritative game state on a server you control.
  Client integrity is tamper evidence, not proof that a player is trustworthy.
- NREA does **not** implement malware concealment, anti-debug/anti-VM, analyzer disruption, prompt
  injection, DRM bypass, exploit/cheat development, or kernel components. These are architectural
  boundaries, not flags.
- Built-in secret detection is pattern-based and may miss novel formats. External scanners can be added.

See [docs/threat-model.md](docs/threat-model.md), [SECURITY.md](SECURITY.md), and
[docs/competitive-analysis.md](docs/competitive-analysis.md).

## Buildathon and evidence

- [docs/nexus-build-log.md](docs/nexus-build-log.md) — real milestones, tests, and outcomes.
- [docs/NEXUS-LOG.md](docs/NEXUS-LOG.md) — per-session Nexus usage log.
- [docs/evidence/SESSIONS.md](docs/evidence/SESSIONS.md) and [docs/evidence/COMMITS.md](docs/evidence/COMMITS.md) —
  generated by `python tools/evidence.py` from OpenCode's own session store.
- [docs/AI-DISCLOSURE.md](docs/AI-DISCLOSURE.md) — AI assistance disclosure.
- [docs/SUBMISSION-CHECKLIST.md](docs/SUBMISSION-CHECKLIST.md) — submission checklist (deadline Mon Dec 21, 2026, 07:59 UTC).
- [docs/launch-drafts.md](docs/launch-drafts.md), [docs/demo-video-script.md](docs/demo-video-script.md) — drafts only; not published.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python tools/secret_scan.py --all
python scripts/validate-schemas.py
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [TASKS.md](TASKS.md), [STATUS.md](STATUS.md),
[RELEASE-GATES.md](RELEASE-GATES.md), and [CHANGELOG.md](CHANGELOG.md).

## License

MIT — see [LICENSE](LICENSE). Third-party notices: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
