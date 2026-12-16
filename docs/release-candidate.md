# Release candidate 0.1.0-rc.1 — verification record (2026-12-16 UTC)

## Toolchain on build machine
- rustc 1.100.0, cargo 1.100; .NET SDK 10.0.300; Node v24.14.1; Python 3.12.10; Windows x86_64.
- External tools absent: gitleaks, syft, osv-scanner, trivy, cosign → reported UNKNOWN/SKIPPED.

## Checks run
- `cargo fmt --all -- --check` — pass.
- `cargo clippy --workspace --all-targets -- -D warnings` — pass.
- `cargo test --workspace` — 11 integration + 9 unit tests pass.
- `python tools/secret_scan.py --all` — pass (public repo secret scan).
- `python scripts/validate-schemas.py` — `checked=9 failed=0`.
- `scripts/run-benchmarks.ps1` — all 3 fixtures completed; raw evidence committed.
- `scripts/demo.ps1` — real .NET demo end-to-end (self-test baseline/protected PASS, signed verify OK,
  tamper detected).
- `scripts/clean-install-test.ps1` — copied `nrea.exe` outside repo, emptied PATH, ran version/doctor/
  scan/protect/verify/compare/ai benchmark against a copied fixture: verify ok=True files=6.

## Standalone clean-PATH test output (summary)
```
nrea 0.1.0
nrea 0.1.0 on windows/x86_64
  cargo/rustc/dotnet/node/python/gitleaks/syft/osv-scanner/trivy/cosign MISSING
scanned 12 files (5613 bytes) in 'release': 7 findings (high 3, medium 3, low 1)
protected 'release' -> 'protected': copied 6 files (4042 bytes), removed 3, archived 3
verify 'protected': OK (expected 6, verified 6, missing 0, modified 0, unexpected 0)
AI Shield benchmark: baseline 8/8 -> protected 1/8; deterministic oracle MEASURED, LLM NOT MEASURED
standalone clean-PATH test OK
```

## Gate status
See `RELEASE-GATES.md`: G01–G22 and G24–G27 PASS; **G23 clean-environment installation is PARTIAL**
(standalone binary verified outside repo with empty PATH, but not yet on a fresh OS/VM).

## Known defects / limitations
- Unity package not runtime-verified in a real Unity Editor (Experimental).
- LLM and human reconstruction benchmarks NOT MEASURED (harness ready; no paid model spend/human sessions).
- Peak memory NOT MEASURED.
- External supply-chain tools only detected, not executed (not installed here).
- CI workflow added locally; first GitHub Actions run not yet observed.
- Default asset policy `**/*proprietary*` archives `proprietary-rules.dat` in the .NET fixture; the app
  still passes its self-test, but users should review sensitive-asset globs for runtime assets.

## Not yet done before v0.1.0 final
- Fresh OS/VM install verification (G23).
- Release binaries + git tag.
- Human-narrated demo video.
- HackerSquad submission package.
