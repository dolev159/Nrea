<p align="center"><img src="docs/assets/nrea-logo.svg" alt="NREA — Protect. Verify. Prove." width="420"></p>

# NREA — Open-source software protection for the AI era

**NREA (No Reverse Engineering Agents)** is a free, local-first, open-source platform that helps developers
find and reduce unintended intellectual-property exposure in release artifacts, harden releases safely,
verify artifact integrity and provenance, and **measure** how much proprietary information remains
recoverable by human and AI analysts.

**Protect. Verify. Prove.**

Built for the Fireworks Ultra-fast Buildathon (Dec 14–20, 2026), Indie track, with OpenCode + Fireworks
Nexus Auto (`nexus-fireworks/auto`). See [docs/AI-DISCLOSURE.md](docs/AI-DISCLOSURE.md) and
[docs/NEXUS-LOG.md](docs/NEXUS-LOG.md).

![NREA dashboard preview](docs/assets/dashboard-preview.png)

## What it does

```
DISCOVER -> ANALYZE -> PROTECT -> VERIFY -> BENCHMARK -> REPORT
```

- **Exposure scanning** — detects accidentally shipped source files, debug symbols (PDB etc.),
  source maps (JSON source maps with embedded `sourcesContent`; non-source-map `.map` runtime files are
  not false-flagged), development configs, internal notes, secret-like patterns, sensitive metadata, and
  policy-classified proprietary assets. Optional external **gitleaks** adapter runs when installed.
- **Reversible release hardening** — stages a protected copy (never edits the original) with dry-run,
  action logs, private symbol/source-map archive, deterministic SHA-256 manifest, and optional Ed25519
  signature. Policy supports explicit `ignore_globs` with suppressed-finding notes.
- **Integrity + provenance verification** — verifies manifests, trusted public keys, missing/modified/
  unexpected files, and signed in-toto Statement v1 / SLSA-style provenance (`nrea attest`,
  `nrea verify --provenance`). Produces clear tamper reports.
- **Asset protection workflow** — asset inventory and developer-defined sensitivity classification,
  private archiving of sensitive assets, and signed distribution metadata guidance.
- **Secure architecture advisory** — flags likely client-side entitlement/licensing logic and recommends
  server-authoritative design.
- **NREA AI Shield** — AI-oriented exposure assessment plus a reproducible reconstruction-resistance
  benchmark on first-party synthetic fixtures. It measures **actual recoverability of known information**
  before and after protection (not token amplification), never uses prompt injection, misleading
  instructions, or analyzer disruption. Includes a deterministic oracle, an opt-in LLM harness, and a
  human task pack.
- **Reports** — canonical JSON (`schemas/report.schema.json`), SARIF 2.1.0, and a polished self-contained
  HTML dashboard with severity charts, finding filters, actions, before/after, integrity, benchmarks,
  capabilities, completeness, and limitations.
- **Integrations** — verified **Unity** UPM Editor package + build hook (real Unity 6000.7.0f1 batchmode
  build), .NET MSBuild targets + app-side manifest verifier, JavaScript wrapper + Ed25519 manifest
  verifier, GitHub composite action, and optional external tool detection (gitleaks, syft, osv-scanner,
  trivy, cosign).

## Quick start

Requirements: Rust 1.80+ (tested 1.100). Optional: .NET SDK 10, Node 20+, Unity 6000.x, gitleaks.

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
integrity + signature, signs and verifies provenance, detects controlled tampering, compares
before/after, benchmarks it, and runs the AI Shield benchmark.

On Linux/WSL: `bash scripts/linux-e2e.sh` builds the release binary and runs the pipeline from a
temporary directory with an empty `PATH` (clean-environment check).

### Manual pipeline on any release directory

```sh
nrea init --dir ./nrea-config --profile standard --generate-keys
nrea scan ./release --profile standard --json scan.json --sarif scan.sarif --html scan.html
nrea protect ./release --output ./protected --dry-run
nrea protect ./release --output ./protected --profile hardened --sign-key ./nrea-config/nrea-signing-key.json
nrea verify ./protected --public-key ./nrea-config/nrea-public-key.json
nrea attest ./protected --sign-key ./nrea-config/nrea-signing-key.json
nrea verify ./protected --provenance --public-key ./nrea-config/nrea-public-key.json
nrea compare ./release ./protected --json compare.json
nrea benchmark ./protected --command "./protected/MyApp.exe --self-test" --runs 5 --json bench.json
nrea sbom ./protected --output sbom.json
nrea ai scan ./release --json ai-scan.json
nrea ai benchmark ./release --protected ./protected --tasks benchmarks/tasks/dotnet-demo.json --json ai.json
nrea report --input scan.json --format html --output dashboard.html --protect protect.json --compare compare.json --verify verify.json --benchmark bench.json --ai ai.json
```

Exit codes: `0` ok, `1` policy/verification gate failed, `2` usage or IO error.

## Measured results (first-party synthetic fixtures, 2026-12-16)

Reproduced by `scripts/run-benchmarks.ps1` (generic/JS/.NET) and `scripts/unity-e2e.ps1` (Unity).
Raw JSON: [`benchmarks/raw/`](benchmarks/raw). Dashboards: [`benchmarks/results/`](benchmarks/results).

| Fixture | Files | Bytes | Findings | AI Shield oracle (exposed tasks) | Functional self-test |
|---|---|---|---|---|---|
| generic-release | 11 → 5 | 2,605 → 1,034 | 7 → 0 | 8/8 → 1/8 | not executable (NOT MEASURED) |
| javascript-demo | 7 → 3 | 3,127 → 1,234 | 5 → 0 | 7/7 → 2/7 | `node app.js`: 5/5 both, median 86 ms → 85 ms |
| dotnet-demo | 8 → 4 | 190,204 → 175,462 | 7 → 0 | 7/7 → 2/7 | `Nrea.Demo.exe --self-test`: 5/5 both, median 75 ms → 87 ms |
| unity-demo (real Unity 6000.7.0f1 player) | 165 → 165 | 95,943,354 → 95,943,354 | 1 → 0 | not run | `NreaUnityDemo.exe --self-test`: 5/5 both, median 2700 ms → 2709 ms |

**LLM benchmark (MEASURED via Nexus Auto, 2026-12-16, budget 4096 output tokens, temperature 0):**
Fireworks Nexus Auto routed tasks to `deepseek-v4p1-flash-1214-ultrafast` (one baseline task to
`glm-5p3-flash`). Baseline: **22/22** task items recovered with evidence across the three fixtures.
Protected: **19/22** correct classifications; all **5/5 residual runtime items** still recovered, and
**0/17 removed sensitive items** recovered (oracle confirms they are absent). Three protected-task
failures are reported honestly: two false-PRESENT hallucinations (generic T6, JS T4) and one
empty-content reasoning-budget exhaustion (dotnet T4). Total reported inference cost: **$0.0555**.
Raw: `benchmarks/raw/*/llm-*.json`.

**Honest labels:** the AI Shield oracle result is **MEASURED** deterministically. LLM runs are
**MEASURED** with raw answers/costs committed. Human participant results remain **NOT MEASURED**
(protocol ready in [benchmarks/tasks/human-tasks.md](benchmarks/tasks/human-tasks.md)). Residual
exposed tasks are expected runtime material (minified bundle constant, package/dependency metadata,
launcher text, compiled assembly). Peak memory is **NOT MEASURED**.
See [docs/benchmark-methodology.md](docs/benchmark-methodology.md) and
[docs/benchmark-results.md](docs/benchmark-results.md).

## Repository layout

```
crates/
  nrea-core/        data model, policy/profiles, bounded filesystem traversal, glob rules
  nrea-scan/        IP-exposure scanner, asset inventory, external adapters (gitleaks/syft)
  nrea-integrity/   deterministic SHA-256 manifests, Ed25519 signing, verification, provenance
  nrea-protect/     dry-run planning, staged hardening, private archive, action log
  nrea-report/      JSON, SARIF 2.1.0, safe self-contained HTML dashboard
  nrea-benchmark/   compare, functional/performance measurement, AI Shield oracle
  nrea-cli/         the `nrea` command-line interface
integrations/
  unity/            UPM Editor package + build hook (verified Unity 6000.7.0f1 batchmode)
  dotnet/           MSBuild targets + NreaVerifier (manifest integrity verifier)
  javascript/       scan wrapper + Ed25519 verify-manifest.mjs
  github-actions/   composite action + example workflow
fixtures/           first-party synthetic releases (.NET, JavaScript, generic, Unity)
benchmarks/         tasks/, raw evidence (incl. llm-*.json), results dashboards
schemas/            versioned JSON Schemas (report, policy, manifest, AI benchmark, provenance)
scripts/            demo, benchmark runner, unity-e2e, linux-e2e, schema validator, optional LLM harness
docs/               threat model, competitive analysis, architecture, support matrix, provenance, external tools, build log
```

## Protection profiles

| Profile | What it does | What it does not do |
|---|---|---|
| `audit` | Read-only inventory, exposure findings, asset classification, advisory | No file changes, no manifest |
| `standard` | Archives debug symbols/source maps/sensitive assets outside public output, removes shipped source/dev config/internal docs/metadata, writes deterministic manifest (signs if `--sign-key` given) | No binary rewriting; unsigned unless key supplied |
| `hardened` | Standard + requires Ed25519-signed manifest, stricter policy gate (`fail_on: medium`), extra prohibited globs | Requires `--sign-key`; still not an unbypassable boundary |
| `custom` | Developer-defined JSON policy with explicit limits, actions, ignore globs, and compatibility budget | Behavior defined by your policy |

A profile is not "stronger" because it changes more files. Every transformation is logged with purpose,
reversibility, and destination; the original artifact is never modified.

## Platform support (summary)

| Area | Status | Notes |
|---|---|---|
| Generic release directories | Supported | Scan/protect/verify/compare/benchmark/SBOM, tested on Windows and Linux |
| Windows release artifacts | Supported | Cross-platform Rust code; file-level auditing; no PE rewriting |
| .NET release auditing + MSBuild targets | Supported | Real .NET 10 publish demo passes end-to-end; PDB archived; app-side verifier included |
| Unity release auditing + Editor package | Supported (verified on Unity 6000.7.0f1) | Real batchmode Windows Standalone build, build hook metadata + post-build scan, player self-test 5/5 before/after protection; GUI not clicked interactively; other Unity versions untested |
| JavaScript/TypeScript release auditing | Supported | Fixture with source map, source, dev config, dev notes; Node Ed25519 verifier |
| Electron release auditing | Planned | Directory-level auditing applies; no Electron-specific adapter yet |
| Native executable exposure auditing | Experimental | Metadata/debug-symbol presence only; no disassembly/rewriting |
| Linux workflows | Supported (WSL2 Ubuntu 24.04) | Full test suite + clean-PATH standalone pipeline verified; see `docs/release-candidate-linux.md` |
| macOS workflows | Experimental | Cross-platform code; not verified on macOS |
| Unreal, Android, iOS, Java, Kotlin, Swift, Python, Godot | Planned/Unsupported | No platform adapters; no support claims from file extensions |
| Integrity, signing, tamper detection, provenance attestation, asset inventory | Supported | Covered by unit/integration tests and raw benchmark evidence |
| AI Shield oracle + LLM benchmark | Supported / MEASURED | Deterministic oracle + real Nexus Auto LLM runs (raw answers + costs) |
| Human reconstruction benchmark | Harness ready, NOT MEASURED | Task pack + protocol; no sessions yet |
| External supply-chain tools | Optional adapters | gitleaks adapter live-tested; syft adapter if installed; missing tools UNKNOWN/SKIPPED, never clean |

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
- Built-in secret detection is pattern-based and may miss novel formats; external gitleaks can report
  false positives in vendored runtime frameworks (use policy `ignore_globs` deliberately and review it).
- Provenance is local in-toto Statement v1 / SLSA-style signed JSON; it is not a transparency-log
  service like Sigstore. See [docs/provenance.md](docs/provenance.md).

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
node --test integrations/javascript/verify-manifest.test.mjs
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [TASKS.md](TASKS.md), [STATUS.md](STATUS.md),
[RELEASE-GATES.md](RELEASE-GATES.md), and [CHANGELOG.md](CHANGELOG.md).

## License

MIT — see [LICENSE](LICENSE). Third-party notices: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
