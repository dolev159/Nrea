# NREA documentation index

NREA is open-source Anti-Reverse-Engineering & AI-Reconstruction Resistance for games, apps, and
software. It scans release artifacts, stages cleaner copies, virtualizes selected logic, verifies
integrity and provenance, and measures reconstruction exposure with a deterministic oracle. This
page is the navigation map for the repository documentation; it links only to existing files and
evidence. For status definitions, see the [capability and platform support matrix](support-matrix.md).

## Start here

- [Quick start from a clean checkout](first-run.md#from-a-clean-checkout) — try the Node verifier or exercise the Rust CLI without installing `nrea`.
- [Manual walkthrough](first-run.md#manual-walkthrough) — scan, sign and verify in a fresh folder, then deliberately change a file.

- [README](../README.md) — project overview, quick start, measured headline results, and limitations.
- [Installing NREA](installation.md) — release assets, checksum verification, source builds, and
  troubleshooting.
- [FAQ](FAQ.md) — practical answers about scan/protect/verify, AI Shield honesty, platforms,
  server-side authority, privacy, limitations, and contributing.
- [Benchmark leaderboard](leaderboard.md) — evidence-linked summary of MEASURED and NOT MEASURED
  results.
- [Release candidate workflow](release-candidate.md) — signed release workflow and verified release
  record.
- [Architecture](architecture-overview.md) — workspace layout, trust boundaries, data flow, and defensive
  boundaries. Historical note: [architecture.md](architecture.md).
- [Custom bytecode VM](vm.md) — `nrea protect --vm` and `nrea vm`.
- [Testing and verification](testing.md) — `verify-all` harnesses, individual suites, and evidence
  hygiene.
- [Public roadmap](roadmap.md) — current priorities, research gaps, and non-goals.
- [Competition demo](COMPETITION-DEMO.md) — historical 1.2.0 walkthrough. Current pack: [competition/SUBMISSION.md](competition/SUBMISSION.md).
- [Independent validation](INDEPENDENT-VALIDATION.md) — historical Phase 9 record for 1.2.0. Current review: [V2-RELEASE-READINESS.md](V2-RELEASE-READINESS.md).
- [Engineering status](ENGINEERING-STATUS.md) — audit findings, fixed P1 defects, and remaining backlog.
- [Quality gates](QUALITY-GATES.md) — format, Clippy, tests, audit, SBOM, and SARIF/HTML evidence.
- [v2 engineering board](V2-ENGINEERING-BOARD.md) · [v2 quality gates](V2-QUALITY-GATES.md) · [v2 evidence index](V2-EVIDENCE-INDEX.md)
- [Benchmark methodology](benchmark-methodology-v2.md) — 100-program functional-equivalence suite.
- [Competitor comparison](competitor-comparison-v2.md) — historical labeled BLA 3.10.15 comparison. Current matrix: [research/COMPETITOR-MATRIX.md](research/COMPETITOR-MATRIX.md).
- [Production readiness](PRODUCTION-READINESS.md) — engineering self-assessment, not third-party certification.
- [Troubleshooting](TROUBLESHOOTING.md) · [migration](MIGRATION.md) · [configuration](../configs/README.md) · [FAQ](FAQ.md)
- [Threat model](threat-model-v2.md) — assets, adversaries, and residual risk.
- [Known limitations](LIMITATIONS.md) — honest protection, detection, and measurement limits.
- [Defensive boundaries](DEFENSIVE-BOUNDARIES.md) — in-scope release integrity and what must stay server-side.
- [Supported platforms](PLATFORMS.md) — host and format matrix.
- [Examples](../examples/README.md) — authorized Unity, Unreal, Godot, Electron, WASM, Rust, .NET, JavaScript, Android, and native samples.

## Capabilities and platforms

- [Capability and platform support matrix](support-matrix.md) — Supported / Experimental / Planned /
  Unsupported statuses with acceptance evidence.
- [Protection planner (`nrea plan`)](protection-planner.md) — deterministic, read-only advisory plans
  from scan reports; never executes commands or modifies artifacts.
- [Server isolation](server-isolation.md) — why client-side protection is not a trust boundary and the
  reference server/thin-client demo.
- [Asset protection and signed distribution metadata](asset-protection.md) — asset classification,
- [Experimental post-quantum hybrid envelope](post-quantum-envelope.md) ? bounded ML-KEM-768 + HKDF-SHA256 + AES-256-GCM `.nreapq` file envelope (Node >= 24 stdlib only; separate experimental integration).
- [Experimental post-quantum manifest signing](post-quantum-signing.md) ? optional ML-DSA-65 signature over canonical manifest bytes (Node >= 24 stdlib only; separate from Rust Ed25519 verification).
- [MCP server (local stdio)](mcp-server.md) ? experimental read-only MCP tools (`nrea_scan`, `nrea_verify`, `nrea_plan`, `nrea_doctor`) with root-confined paths, no shell and bounded output.
- [MCP integration examples](mcp-integration-examples.md) ? client configs and smoke tests for the read-only MCP server.
- [Signed release metadata](release-metadata.md) ? offline `nrea-release-metadata-v1` primitive with optional owner-key-gated workflow signing, local metadata/revocation keyring rotation, signed revocation lists v2 and a persisted local freshness floor (releases remain unsigned until owner secrets exist).
- [Signed release provenance](release-provenance.md) ? local `nrea-release-provenance-v1` statement binding tag/commit/run id/metadata hash, optionally generated by the owner-key-gated release workflow (not OIDC/SLSA or a transparency log).
- [Local signed transparency ledger](release-ledger.md) ? experimental append-only hash-chained ledger for release metadata and revocation digests with local keyring verification and manual signer rotation (local only, no network transparency log).
- [Release workflow signing](release-workflow-signing.md) ? wired optional signing/allowlist verification and remaining owner key/environment steps.
  private archiving, signed manifests, and AES-256-GCM encryption at rest.
- [Application-side manifest verifier SDK](sdk-verifiers.md) — JavaScript, .NET, Java, and Python
  verifiers sharing the canonical manifest format.
- [Release provenance and attestation](provenance.md) — local signed in-toto/SLSA-style provenance
  with Ed25519 and trusted-key verification.
- [Optional external tools](external-tools.md) — gitleaks, syft, osv-scanner, trivy, and cosign
  capability handling; missing tools are reported `UNKNOWN`/`SKIPPED`, never clean.
- [Threat model](threat-model.md) — assets, adversaries, and defensive scope.

### Platform adapters and integrations

| Platform / format | Status | Documentation |
| --- | --- | --- |
| Java / JAR / WAR | Supported for read-only auditing; no archive rewriting | [Java release auditing](java-auditing.md) |
| Electron / ASAR and fuses | Experimental; synthetic fixtures only | [Electron/ASAR and fuse auditing](electron-auditing.md) |
| Tauri v2 | Experimental; synthetic fixtures only | [Tauri v2 release auditing](tauri-auditing.md) |
| Android APK / DEX | Experimental; synthetic fixtures only | [Android APK release auditing](android-auditing.md) |
| iOS IPA | Experimental; synthetic fixtures only | [iOS IPA release auditing](ios-auditing.md) |
| Python releases | Experimental; synthetic fixture only | [Python release auditing](python-auditing.md) |
| Web Shield bundles | Experimental; synthetic fixture only | [Web release-bundle auditing](web-auditing.md) |
| Unreal Engine `.pak` / IoStore | Experimental; synthetic fixtures only | [Unreal Engine release auditing](unreal-auditing.md) |
| Unreal real-engine validation | NOT MEASURED (no Unreal editor/packaging tools installed locally) | [Unreal real validation](unreal-real-validation.md) |
| Godot PCK | Supported for auditing (synthetic v1/v2/v4 fixtures + real Godot 4.7.2 format-4 export audited: 12 entries, 7 PCK findings, complete=true) | [Godot release auditing](godot-auditing.md) ? [Real Godot validation](godot-real-validation.md) |
| Unity IL2CPP metadata | Experimental; full parsing on synthetic v27/29/31 fixtures; real Unity 6000.6.11f1 metadata version 108 partially observed (500-byte header/41 sections, 21,515 strings, 3,538 literals, 49 images, image names; type/method/field/attribute tables and image type counts not decoded; `complete=false`) | [Unity IL2CPP metadata auditing](unity-il2cpp-auditing.md) |
| Unity AssetBundle (UnityFS) | Experimental; synthetic fixtures parse; real Unity 6000.6.11f1 bundles parsed completely via bounded LZ4HC blocks-info decompression (data blocks never read/decompressed; LZMA/LZHAM/encrypted remain partial) | [Unity AssetBundle metadata auditing](unity-assetbundle-auditing.md) |
| Native PE / ELF / Mach-O metadata | Supported for metadata auditing; no disassembly or rewriting | [Native binary auditing](native-auditing.md) |
| Secure Architecture analyzer | Experimental; synthetic multi-language fixture | [Secure Architecture assessment](architecture-assessment.md) |
| Unity build integration | Verified on Unity 6000.7.0f1 Mono; IL2CPP verified on 6000.6.11f1 | [Unity IL2CPP build evidence](unity-il2cpp.md) |

### Hardening and research notes

- [JavaScript hardening research](js-hardening-research.md) — opt-in stronger obfuscation profiles
  and their measured limits.
- [.NET deployment hardening](dotnet-hardening.md) — single-file, trimmed, and Native AOT variants.
- [Unity build hardening](unity-hardening.md) — managed stripping and engine-code stripping evidence.
- [Native build hardening](native-hardening.md) — GCC flags, stripping, and symbol visibility evidence.
- [Java build hardening](java-hardening.md) — `javac -g:none` evidence.
- [WebAssembly protection](wasm-protection.md) — WAT-disassembly reconstruction benchmark.

## Benchmarks, AI Shield, and evidence

- [Benchmark results](benchmark-results.md) — full MEASURED results, raw-evidence references, and
  NOT MEASURED gaps.
- [Benchmark leaderboard](leaderboard.md) — ranked exposure-reduction and hardening summaries with
  explicit labels.
- [Benchmark methodology](benchmark-methodology.md)
- [Detection metrics corpus](../fixtures/detection-corpus/README.md) — fixtures, labels, oracle, LLM harness, and
  failure classes.
- [Statistical methods](statistical-methods.md) — task/case denominators, failure classes,
  Clopper-Pearson intervals, and required-trials caveats.
- [AI Shield functional reconstruction](ai-shield-reconstruction.md) — `function_io` task design,
  scoring, and budget-exhaustion interpretation.
- [Human software-understanding benchmark](human-benchmark.md) — harness and protocol; status
  **NOT MEASURED**.
- [Regression benchmarks](regression-benchmarks.md) — functional, timing, memory, and adapter
  regression suite.
- [Large JavaScript benchmark](js-large-benchmark.md) — larger synthetic JS fixture evidence.
- [Large-build benchmarks](large-build-256mb.md) ? MEASURED single-machine synthetic 256 MiB through 10 GiB results (real applications/file mixes NOT MEASURED); see also [512 MiB](large-build-512mb.md), [1 GiB](large-build-1024mb.md), [2 GiB](large-build-2048mb.md), [4 GiB](large-build-4096mb.md), [8 GiB](large-build-8192mb.md) and [10 GiB](large-build-10240mb.md).
- [Competitive validation](competitive-validation.md) ? public-source BLA comparison, measured NREA evidence, and fair-comparison protocol.
- [Preliminary local BLA comparison](bla-local-comparison.md) ? measured artifact/functional/scan comparison on two synthetic JS fixtures (no LLM runs).
- [BLA LLM comparison protocol (prepared, NOT MEASURED)](bla-llm-comparison-protocol.md) ? zero-cost plan and spend-gated orchestrator for an equivalent-condition LLM comparison.
- [AI Shield gap analysis](ai-shield-gap-analysis.md) ? measured inventory, failure classes and multi-model/human plan.
- [LLM reasoning-budget research](llm-budget-research.md) — 16k vs 32k token budget results and
  caveats.
- [Higher-budget Java sweep](higher-budget-sweep.md) — source vs `javap` at 32,768 tokens.
- [Multi-model / route generalization research](multi-model-research.md) — single-route limitation;
  cross-model generalization **NOT MEASURED**.
- [.NET decompiler-assisted reconstruction](dotnet-reconstruction.md) — ILSpy + Nexus Auto evidence.
- [Java source vs `javap` reconstruction](java-reconstruction.md) — 16k-token baseline results.
- [Raw benchmark evidence](../benchmarks/raw/) — committed JSON and reports per fixture.
- [Rendered dashboards](../benchmarks/results/) — standalone HTML evidence dashboards.
- [OpenCode sessions evidence](evidence/SESSIONS.md) and [machine-readable sessions](evidence/sessions.json)
  — generated by `python tools/evidence.py`.
- [Coding-agent commits evidence](evidence/COMMITS.md) — commits carrying the coding-agent trailer.

## Security reviews and assurance

- [Security self-review record](security-review.md) — internal maintainer self-review; not an
  independent third-party audit.
- [Archived security review rounds](archive/README.md) — historical maintainer self-reviews, not an independent audit.
- [Release security audit (G2)](release-security-audit.md)
- [macOS runtime verification](macos-verification.md)
- [Supply-chain hardening](supply-chain-hardening.md) — pinned GitHub Actions, least-privilege
  permissions, and green-CI release preflight.
- [Protection audit](protection-audit.md) — protection claims and evidence audit.
- [Competitive analysis](competitive-analysis.md) and [honest competitor comparison](competitor-comparison.md)
  — positioning with sources and limitations.
- [Release gates](archive/RELEASE-GATES.md), [security policy](../SECURITY.md), and
  [status](archive/STATUS.md).

## Release, verification, and buildathon records

- [Release verification](release-verification.md) — reproducible checks for published release assets
  and checksums.
- [Release candidate record](release-candidate.md) — current verified release and honest limitations.
- [Linux release candidate record](release-candidate-linux.md) — WSL2 Ubuntu 24.04 verification.
- [Submission checklist](SUBMISSION-CHECKLIST.md) — Fireworks Ultra-fast Buildathon requirements and
  pending owner actions.
- [AI assistance disclosure](AI-DISCLOSURE.md) — OpenCode + Fireworks Nexus Auto usage and the
  non-Nexus scaffolding note.
- [Nexus build log](nexus-build-log.md), [NEXUS-LOG](NEXUS-LOG.md), and
  [Nexus dashboard note](nexus-dashboard-note.md).
- [Demo video script](demo-video-script.md) — draft script; the submission checklist records the
  video as **NOT DONE**.
- [Launch drafts](launch-drafts.md) — drafts only, **NOT PUBLISHED**.
- [Generic release fixture](fixtures-generic-release.md) and
  [JavaScript demo fixture](fixtures-javascript-demo.md) — first-party synthetic fixtures.
- [Research literature](research/software-protection-literature.md) and
  [Firecrawl deep research](research/firecrawl-deep-research.md).

## Project, license, and contributing

- [MIT License](../LICENSE)
- [Contributing guide](../CONTRIBUTING.md)
- [Code of Conduct](../CODE_OF_CONDUCT.md)
- [Third-party notices](../THIRD_PARTY_NOTICES.md)
- [Security policy](../SECURITY.md)
- [Changelog](../CHANGELOG.md)
- [Unity Addressables auditing](unity-addressables-auditing.md) ? [Real Addressables 4.2 validation](unity-addressables-real-validation.md)
