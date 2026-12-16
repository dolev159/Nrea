# Release 0.1.0 — verification record (2026-12-16 UTC)

## Toolchain on build machines
- Windows 11 x86_64: rustc 1.100.0, cargo 1.100; .NET SDK 10.0.300; Node v24.14.1;
  Python 3.12.10; Unity 6000.7.0f1 (Windows Standalone Build Support); gitleaks 8.30.1.
- Linux (WSL2 Ubuntu 24.04) x86_64: rustc 1.100.0, cargo 1.100, Node, Python 3.
- External tools absent (reported UNKNOWN/SKIPPED): syft, osv-scanner, trivy, cosign.

## Checks run
- `cargo fmt --all -- --check` — pass (Windows + Linux).
- `cargo clippy --workspace --all-targets -- -D warnings` — pass.
- `cargo test --workspace` — 49 tests pass (22 unit + 27 integration) on Windows and Linux.
- `node --test integrations/javascript/verify-manifest.test.mjs` — 11/11 pass.
- `dotnet build integrations/dotnet/NreaVerifierDemo/NreaVerifierDemo.csproj -c Release` — pass;
  demo script valid/tampered/unexpected PASS.
- `python tools/secret_scan.py --all` — pass (public repo secret scan).
- `python scripts/validate-schemas.py` — `checked=11 failed=0`.
- `scripts/run-benchmarks.ps1` — all 3 fixtures completed; provenance + verify + tamper + oracle + SBOM.
- `scripts/unity-e2e.ps1` — real Unity 6000.7.0f1 batchmode build succeeded; hook metadata + post-build
  scan; player self-test 5/5 baseline and protected; protect/verify 165 files/tamper detected/benchmark.
- `scripts/demo.ps1` — real .NET demo end-to-end with signed manifest + provenance.
- `scripts/clean-install-test.ps1` (Windows empty PATH) and `scripts/linux-e2e.sh` (WSL Ubuntu empty
  PATH) — standalone binary runs scan/protect/attest/verify/compare/AI benchmark from `/tmp`/temp.
- LLM benchmark via Fireworks Nexus Auto (4096 max tokens): 6 runs, raw answers/costs committed.

## Fixed defects during verification
- `verify --public-key <malformed>` previously failed open (`ok: true`, exit 0). Fixed: fails closed
  with exit 1, `signature_trusted: false`, `signature_invalid` issue; regression test added.
- `protect` previously created an empty output directory before refusing a truncated walk. Fixed:
  walk validated before creating output/private directories.
- Source-map scanner previously flagged non-JSON `.map` runtime files (Mono XML `settings.map`).
  Fixed: only JSON source maps are flagged; regression test added; Unity evidence regenerated.
- Public raw reports previously could include absolute tool/temp/command paths. Fixed: capability
  details use tool names only, archive destinations are relative labels, benchmark command tokens use
  basenames; raw evidence regenerated clean.
- Fixture README documentation was moved out of release fixture directories (`docs/fixtures-*.md`)
  so protected release contents are not documented as present by leftover fixture docs.

## Gate status
See `RELEASE-GATES.md`: G01–G27 PASS with evidence (scope notes: memory and human benchmark NOT
MEASURED; macOS and other Unity versions untested; clean environment verified via standalone empty-PATH
runs on Windows and WSL Ubuntu 24.04).

## CI and release
- GitHub Actions `ci` + `secret-scan` green on commit `372e901` (run 49819818697); includes Linux
  fmt/clippy/test, CLI smoke test, schema validation, secret scan.
- Tag `v0.1.0` pushed; GitHub Actions `release` workflow (run 49819283575) built and uploaded
  `nrea-linux-x86_64`, `nrea-windows-x86_64.exe`, `nrea-macos-x86_64` with SHA-256 checksums to
  https://github.com/dolev159/Nrea/releases/tag/v0.1.0 . Local Windows/Linux binaries were also built
  from the tag and uploaded. (Main also contains a non-functional clippy-only refactor `372e901` for
  non-Windows `is_link_or_reparse`.)

## Known limitations
- Human reconstruction benchmark NOT MEASURED (protocol ready).
- Peak memory NOT MEASURED.
- Unity GUI window not clicked interactively; other Unity versions untested.
- External tools other than gitleaks not installed (UNKNOWN/SKIPPED).
- Provenance is local signed in-toto/SLSA-style JSON, not a transparency-log service.
- CI workflow added; first GitHub Actions run pending observation after push.
