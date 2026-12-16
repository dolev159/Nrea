# NREA status — 2026-12-16 (UTC)

**Current stage:** v0.1.0 release-ready (all mandatory gates G01–G27 pass with evidence; scope notes
documented). Remaining non-gate deliverables: git tag/release binaries, human-narrated demo video,
HackerSquad submission.

## Working now (verified)
- Rust workspace builds on Windows and Linux (WSL2 Ubuntu 24.04); fmt + clippy clean; 49 tests pass
  on both platforms (22 unit + 27 integration, including 10 extra security tests and 4 provenance tests).
- End-to-end pipeline verified on four first-party fixtures: real .NET 10 publish, JavaScript demo,
  generic release, and a real **Unity 6000.7.0f1** Windows Standalone player build (batchmode).
- Provenance attestation (`nrea attest` + `nrea verify --provenance`) verified with raw evidence.
- Optional external adapters: gitleaks 8.30.1 live-tested (redacted, bounded, relative paths only);
  syft/osv-scanner/trivy/cosign reported UNKNOWN when missing.
- Policy `ignore_globs` + scanner fix: Mono XML `settings.map` runtime files no longer false-flagged
  as source maps; Unity policy suppresses known vendored gitleaks false positives.
- App-side verifiers: JS Ed25519 verifier (11/11 node tests), .NET manifest verifier + demo.
- JSON Schema validation of raw outputs: `checked=11 failed=0`.
- Real LLM benchmark through Fireworks Nexus Auto: baseline 22/22 recovered; protected 19/22
  classifications, 0/17 removed sensitive items recovered, 5/5 residual runtime items recovered;
  cost $0.0555; raw answers/costs committed.
- Clean-environment standalone runs: Windows empty PATH and WSL Ubuntu empty PATH (`linux-e2e.sh`).
- Security defect found by tests fixed: malformed trusted public key now fails closed (exit 1).

## Measured headline
- generic-release: findings 7→0, oracle 8/8→1/8, LLM 8/8→7/8 (1 false PRESENT).
- javascript-demo: findings 5→0, oracle 7/7→2/7, LLM 7/7→6/7 (1 false PRESENT), `node app.js` 5/5 both (86→85 ms).
- dotnet-demo: findings 7→0, oracle 7/7→2/7, LLM 7/7→6/7 (1 reasoning-budget exhaustion), self-test 5/5 both (75→87 ms, noise).
- unity-demo (real Unity player): findings 1→0, 165 files verified, tamper detected, self-test 5/5 both (~2700→2709 ms).

## Honest gaps / not measured
- Human software-understanding sessions: NOT MEASURED (task pack + protocol ready).
- Peak memory: NOT MEASURED.
- macOS: not verified (Linux + Windows verified).
- Unity GUI window not clicked interactively; other Unity versions untested.
- External tools other than gitleaks not installed here (UNKNOWN/SKIPPED).
- CI and release workflows observed green on GitHub Actions (commit 372e901): `ci` and `secret-scan`
  pass; `release` built and uploaded Windows/Linux/macOS assets for tag `v0.1.0`.

## Next critical path
1. Record human-narrated demo video and complete `docs/SUBMISSION-CHECKLIST.md`.
2. Submit on HackerSquad (deadline Mon Dec 21, 2026, 07:59 UTC) with private Nexus dashboard screenshot.
