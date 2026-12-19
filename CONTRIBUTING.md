# Contributing to NREA

Thanks for helping make NREA a trustworthy, evidence-driven software-protection platform.

## Ground rules

- Only protect software you own or are explicitly authorized to test.
- Defensive boundaries are architectural: no malware concealment, analyzer disruption, hidden
  prompt injection, DRM/access-control bypass, exploit/cheat tooling, or kernel components.
  Runtime integrity checks and fail-closed debugger detection in `nrea-vm` are allowed; they
  raise the cost of casual analysis and do not claim absolute protection.
- Never claim a capability without an acceptance test and honest documentation (Supported /
  Experimental / Planned / Unsupported).
- Never fabricate benchmarks. Label every number MEASURED, MODELED, or NOT MEASURED.
- Never commit secrets, keys, `.env` files, or private paths. The repo is public; hooks and CI run
  `tools/secret_scan.py`.

## Development workflow

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python tools/secret_scan.py --all
python scripts/validate-schemas.py
```

The development secret scanner streams Git history. Exit `1` means blocked content;
exit `2` means the scan could not complete (check the checkout and revision range).
Only exit `0` is a clean result. Use a full checkout for `--all`: Git can only scan
history available locally. Run `python tools/test_secret_scan.py` for regression checks.

- Add tests for every security-sensitive change (path traversal, symlinks/junctions, dry-run writes,
  staging boundaries, manifest determinism, signature verification, tamper detection, HTML escaping,
  bounded reads, timeouts, malformed inputs).
- Keep changes small and reviewable.
- Update `docs/support-matrix.md` and `docs/benchmark-results.md` when behavior or measurements change.
- Run `python tools/evidence.py` after code changes and commit updated `docs/evidence/`.

## Good first issues

- Add a new policy rule with positive and negative fixtures (for example, detecting `.dSYM` bundles).
- Add a real Unity build fixture and move Unity from Experimental to Supported with acceptance evidence.
- Add a Linux/macOS end-to-end script mirroring `scripts/demo.ps1`.
- Add a `--max-file-bytes` test matrix for bounded content scans.
- Add a JSON Schema validation step for protect/verify/compare reports.
- Add a parser for external `gitleaks`/`osv-scanner` JSON output (optional adapters).
- Add cross-platform memory measurement for benchmarks (currently NOT MEASURED).
- Improve HTML dashboard accessibility and print styles.

## License

By contributing you agree that your contributions are licensed under the MIT License.
