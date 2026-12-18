# NREA documentation index

NREA is an open-source, local-first release security toolkit for auditing release artifacts, staging
cleaner copies, verifying integrity and provenance, and measuring what AI analysts can recover. This
page is the navigation map for the repository documentation; it links only to existing files and
evidence. For status definitions, see the [capability and platform support matrix](support-matrix.md).

## Start here

- [First run: scan, sign and verify](first-run.md) — follow the CLI test in a fresh folder, including a deliberate verification failure.

- [README](../README.md) — project overview, quick start, measured headline results, and limitations.
- [Installing NREA](installation.md) — release assets, checksum verification, source builds, and
  troubleshooting.
- [FAQ](FAQ.md) — practical answers about scan/protect/verify, AI Shield honesty, platforms,
  server-side authority, privacy, limitations, and contributing.
- [Benchmark leaderboard](leaderboard.md) — evidence-linked summary of MEASURED and NOT MEASURED
  results.
- [Release candidate workflow](release-candidate.md) — signed release workflow and verified release
  record.
- [Architecture](architecture.md) — workspace layout, trust boundaries, data flow, and defensive
  boundaries.
- [Testing and verification](testing.md) — `verify-all` harnesses, individual suites, and evidence
  hygiene.
- [Public roadmap](roadmap.md) — current priorities, research gaps, and non-goals.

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
- [Security review round 2](security-review-round2.md)
- [Security review round 3](security-review-round3.md)
- [Security review round 4](security-review-round4.md)
- [Security review round 5](security-review-round5.md)
- [Security review round 6](security-review-round6.md)
- [Security review round 7](security-review-round7.md)
- [Security review round 8](security-review-round8.md)
- [Security review round 9](security-review-round9.md)
- [Security review round 10](security-review-round10.md)
- [Security review round 11](security-review-round11.md)
- [Security review round 12](security-review-round12.md)
- [Security review round 13](security-review-round13.md)
- [Security review round 14](security-review-round14.md)
- [Security review round 15](security-review-round15.md)
- [Security review round 16](security-review-round16.md)
- [Security review round 17](security-review-round17.md)
- [Security review round 18](security-review-round18.md)
- [Security review round 19](security-review-round19.md)
- [Security review round 20](security-review-round20.md)
- [Security review round 21](security-review-round21.md)
- [Security review round 22](security-review-round22.md)
- [Security review round 23](security-review-round23.md)
- [Security review round 24](security-review-round24.md)
- [Security review round 25](security-review-round25.md)
- [Security review round 26](security-review-round26.md)
- [Security review round 27](security-review-round27.md)
- [Security review round 28](security-review-round28.md)
- [Security review round 29](security-review-round29.md)
- [Security review round 30](security-review-round30.md)
- [Security review round 31](security-review-round31.md)
- [Security review round 32](security-review-round32.md)
- [Security review round 33](security-review-round33.md)
- [Security review round 34](security-review-round34.md)
- [Security review round 35](security-review-round35.md)
- [Security review round 36](security-review-round36.md)
- [Security review round 37](security-review-round37.md)
- [Security review round 38](security-review-round38.md)
- [Security review round 39](security-review-round39.md)
- [Security review round 40](security-review-round40.md)
- [Security review round 41](security-review-round41.md)
- [Security review round 42](security-review-round42.md)
- [Security review round 43](security-review-round43.md)
- [Security review round 44](security-review-round44.md)
- [Security review round 45](security-review-round45.md)
- [Security review round 46](security-review-round46.md)
- [Security review round 47](security-review-round47.md)
- [Security review round 48](security-review-round48.md)
- [Security review round 49](security-review-round49.md)
- [Security review round 50](security-review-round50.md)
- [Security review round 51](security-review-round51.md)
- [Security review round 52](security-review-round52.md)
- [Security review round 53](security-review-round53.md)
- [Security review round 54](security-review-round54.md)
- [Security review round 55](security-review-round55.md)
- [Security review round 56](security-review-round56.md)
- [Release security audit (G2)](release-security-audit.md)
- [macOS runtime verification](macos-verification.md)
- [Supply-chain hardening](supply-chain-hardening.md) — pinned GitHub Actions, least-privilege
  permissions, and green-CI release preflight.
- [Protection audit](protection-audit.md) — protection claims and evidence audit.
- [Competitive analysis](competitive-analysis.md) and [honest competitor comparison](competitor-comparison.md)
  — positioning with sources and limitations.
- [Release gates](../RELEASE-GATES.md), [security policy](../SECURITY.md), and
  [status](../STATUS.md).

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
