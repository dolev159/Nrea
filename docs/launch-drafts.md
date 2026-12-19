# Launch drafts (NOT PUBLISHED — owner approval required before posting)

These are drafts only. Do not publish without explicit owner approval. Do not use fake accounts,
fake stars, spam, or artificial engagement. Claims checked against `docs/benchmark-results.md`,
`docs/support-matrix.md` and `docs/release-candidate.md` on 2026-12-16 UTC. Latest published
release is now v1.1.0 (2026-12-19, tag commit `8f6ed05b8d00`); recheck every number below against
`docs/SUBMISSION.md` before posting. Posts earn no judging points.

## Hacker News (Show HN)

**Title:** Show HN: NREA – open-source IP-exposure auditing and integrity for releases

**Body:**
I built NREA during the Fireworks Ultra-fast Buildathon. It is a local-first Rust CLI that looks at a
release folder and answers two questions with evidence: what proprietary information is accidentally
shipped (source files, PDBs, source maps with embedded sources, dev configs, internal notes, sensitive
assets), and can you verify the artifact after you clean it up?

`nrea scan ./release` reports findings with severity/evidence/remediation. `nrea protect` stages a
copy (never edits the original), archives symbols/maps privately, writes a deterministic SHA-256
manifest and optionally signs it with Ed25519. `nrea verify` detects missing/modified/unexpected files.
`nrea ai benchmark` measures whether known synthetic markers/source are still recoverable before and
after protection — a deterministic oracle, not token counting. We also ran a real LLM benchmark on
our synthetic fixtures through Fireworks Nexus Auto (3 runs per variant): baseline 22/22 recovered,
protected 19/22 classifications with 0/17 removed sensitive items recovered (5/5 residual runtime
items still recoverable), raw answers and $0.14214 reported cost across 3 runs committed in the repo.
We report failures honestly (per run: two false-PRESENT hallucinations and one reasoning-budget
exhaustion).

There is a real .NET 10 demo with a published binary and self-test, plus JavaScript, generic, Unity,
Java/JAR, Electron, Godot and Unreal fixtures (the Unreal and Electron adapters are experimental and
tested on synthetic fixtures only), raw JSON evidence, and HTML dashboards in the repo. It
deliberately does not do anti-debug/anti-VM/prompt injection or binary rewriting; client-side
protection is tamper evidence, not an unbreakable wall.

MIT licensed. Feedback on the threat model, .NET/Unity integrations, and benchmark design welcome.

## Reddit — r/netsec / r/rust / r/gamedev (tailor per community)

**Title:** NREA: open-source release exposure scanner + signed manifests + AI-era reconstruction benchmark

We released NREA (MIT), a Rust CLI for legitimate software protection:
- audit release dirs for accidental source/PDB/source-map/dev-config/asset exposure;
- stage a protected copy with action log + SHA-256 manifest + Ed25519 signature;
- verify integrity and detect tampering;
- benchmark information recoverability before/after with first-party synthetic fixtures.

Measured on our .NET/JS/generic/Unity fixtures: findings 7→0 / 5→0 / 7→0 / 1→0; deterministic
exposure oracle 7/7→2/7 etc.; protected .NET and Unity player self-tests still pass 5/5. Real LLM
benchmark via Nexus Auto (3 runs per variant): baseline 22/22 recovered, protected 19/22
classifications, 0/17 removed sensitive items recovered, 5/5 residual runtime items recovered; raw
answers + $0.14214 reported cost across 3 runs committed. Raw evidence and dashboards are in the
repo. Human reconstruction sessions are NOT MEASURED yet.

Not implemented by design: anti-debug, anti-VM, packers, prompt injection, DRM bypass. We verified the
Unity package on a real Unity 6000.7.0f1 batchmode build and tested clean-PATH standalone runs on
Windows and WSL Ubuntu 24.04; macOS arm64 CI tests/smoke and x86_64 cross-build architecture are
measured, while the published macOS x86_64 binary has not been executed on an Intel Mac. Feedback on
other Unity versions and macOS welcome.

## X / LinkedIn (short)

NREA — Protect. Verify. Prove.

Open-source (MIT) Rust toolkit for the AI era:
- scan releases for accidental IP exposure (source, PDB, source maps, dev configs, assets)
- stage reversible hardening + deterministic SHA-256 manifest + Ed25519 signature
- verify integrity, detect tampering
- measure reconstruction resistance with first-party fixtures (deterministic oracle and Nexus Auto
  LLM benchmark measured; human sessions NOT MEASURED yet)

Built for the Fireworks Ultra-fast Buildathon with OpenCode + Nexus Auto. Evidence + raw results in repo.
No anti-debug/prompt injection/DRM bypass — honest limits documented.

## Unity community

NREA includes an **experimental** Unity UPM Editor package: pick a build output folder, run NREA
scan/protect/verify, collect build metadata (Unity version, platform, Mono/IL2CPP, Development flag) in
a post-build hook. We verified it in a real Unity 6000.7.0f1 batchmode Windows Standalone build
(Mono2x): hook metadata + post-build scan, protected player self-test 5/5, tamper detected. The GUI
window compiles but has not been clicked interactively; other Unity versions (including declared
minimum 2022.3) are untested, and IL2CPP was verified separately on Unity 6000.6.11f1 because the
module was absent on 6000.7.0f1. The .NET demo with real publish output and PDB/source exposure is
verified end-to-end.

## Rust community

Rust workspace with bounded symlink/junction-safe traversal, policy profiles, deterministic manifests,
Ed25519 signatures, SARIF/HTML reports, and a test suite covering dry-run no-write, staging boundaries,
tamper detection, HTML escaping, process timeouts, security regressions and hardening. CI runs
fmt/clippy/tests on Linux. Contributions welcome (see good first issues).
