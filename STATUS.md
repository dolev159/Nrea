# NREA status — 2026-12-16 (UTC)

**Current stage:** v0.1.0 release candidate (`0.1.0-rc.1`), not final.

## Working now (verified)
- Rust workspace builds; `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test --workspace` pass
  (11 integration tests + 9 unit tests = 20 tests; see test output in release candidate doc).
- End-to-end pipeline verified on real .NET 10 publish output, JavaScript demo, and generic release:
  scan → dry-run → protect → verify → tamper detection → compare → benchmark → AI Shield → report.
- JSON Schema validation of raw outputs: `checked=9 failed=0` (`python scripts/validate-schemas.py`).
- Raw benchmark evidence and HTML dashboards committed under `benchmarks/raw/` and `benchmarks/results/`.
- Secret scan of all history passes; public repo protected by hooks + CI.

## Measured headline (deterministic oracle + functional)
- dotnet-demo: findings 7 → 0, oracle exposed 7/7 → 2/7, self-test 5/5 passed both (median 76 → 76 ms).
- javascript-demo: findings 5 → 0, oracle 7/7 → 2/7, `node app.js` 5/5 passed both (89 → 79 ms).
- generic-release: findings 7 → 0, oracle 8/8 → 1/8, not executable (NOT MEASURED).

## Honest gaps / blockers
- **G23 clean-machine installation**: standalone release binary verified outside the repo, but not yet
  on a fresh OS/VM → gate NOT PASS yet.
- **Unity**: UPM package + Editor window + build hook exist and compile against API stubs; not verified
  in a real Unity Editor → Experimental.
- **LLM / human reconstruction benchmarks**: harness + task pack ready; no paid model calls (needs
  explicit owner approval) and no human sessions → NOT MEASURED.
- **Peak memory**: NOT MEASURED.
- **External tools** (gitleaks/syft/osv-scanner/trivy/cosign): not installed here → UNKNOWN/SKIPPED;
  structured adapters pending.
- **Release binaries + submission**: not yet published; demo video needs a human speaker per rules.
- **CI on GitHub Actions**: workflow added locally; first remote run not yet observed.

## Next critical path
1. Verify standalone install on a fresh environment (G23) and record evidence.
2. Observe CI green on push; fix any platform-specific test issue (symlink/junction tests are guarded).
3. Optional (owner approval): run LLM benchmark on synthetic fixtures with a small budget.
4. Record human-narrated demo video and complete `docs/SUBMISSION-CHECKLIST.md`.
