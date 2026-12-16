# Launch drafts (NOT PUBLISHED — owner approval required before posting)

These are drafts only. Do not publish without explicit owner approval. Do not use fake accounts,
fake stars, spam, or artificial engagement. Adjust claims to match `docs/benchmark-results.md`.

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
after protection — a deterministic oracle, not token counting. We did not run paid LLM benchmarks or
claim LLM resistance numbers we don't have.

There is a real .NET 10 demo with a published binary and self-test, plus JS and generic fixtures, raw
JSON evidence, and HTML dashboards in the repo. It deliberately does not do anti-debug/anti-VM/prompt
injection or binary rewriting; client-side protection is tamper evidence, not an unbreakable wall.

MIT licensed. Feedback on the threat model, .NET/Unity integrations, and benchmark design welcome.

## Reddit — r/netsec / r/rust / r/gamedev (tailor per community)

**Title:** NREA: open-source release exposure scanner + signed manifests + AI-era reconstruction benchmark

We released NREA (MIT), a Rust CLI for legitimate software protection:
- audit release dirs for accidental source/PDB/source-map/dev-config/asset exposure;
- stage a protected copy with action log + SHA-256 manifest + Ed25519 signature;
- verify integrity and detect tampering;
- benchmark information recoverability before/after with first-party synthetic fixtures.

Measured on our .NET/JS/generic fixtures: findings 7→0 / 5→0 / 7→0; deterministic exposure oracle
7/7→2/7 etc.; protected .NET self-test still passes 5/5. Raw evidence and dashboards are in the repo.
LLM/human reconstruction runs are NOT MEASURED yet — harness is included but no paid calls were made.

Not implemented by design: anti-debug, anti-VM, packers, prompt injection, DRM bypass. Looking for
feedback, especially on Unity real-build verification and clean-machine install testing.

## X / LinkedIn (short)

NREA — Protect. Verify. Prove.

Open-source (MIT) Rust toolkit for the AI era:
- scan releases for accidental IP exposure (source, PDB, source maps, dev configs, assets)
- stage reversible hardening + deterministic SHA-256 manifest + Ed25519 signature
- verify integrity, detect tampering
- measure reconstruction resistance with first-party fixtures (deterministic oracle; LLM/human NOT MEASURED yet)

Built for the Fireworks Ultra-fast Buildathon with OpenCode + Nexus Auto. Evidence + raw results in repo.
No anti-debug/prompt injection/DRM bypass — honest limits documented.

## Unity community

NREA now includes an **experimental** Unity UPM Editor package: pick a build output folder, run NREA
scan/protect/verify, collect build metadata (Unity version, platform, Mono/IL2CPP, Development flag) in
a post-build hook. We have NOT verified it inside a real Unity Editor yet — it compiles against API
stubs and is clearly marked Experimental. We'd love help testing it on a real Unity build (Unity
2022.3+). The .NET demo with real publish output and PDB/source exposure is verified end-to-end.

## Rust community

Rust workspace with bounded symlink/junction-safe traversal, policy profiles, deterministic manifests,
Ed25519 signatures, SARIF/HTML reports, and 20 tests covering dry-run no-write, staging boundaries,
tamper detection, HTML escaping, and process timeouts. Contributions welcome (see good first issues).
