# Contributing to NREA

Thanks for helping NREA stay useful, reproducible, and honest.

## Ground rules

- Only scan or protect software you own or are explicitly authorized to test.
- Do not add malware concealment, analyzer disruption, hidden prompt injection, DRM bypass, exploit or cheat tooling, or kernel components.
- `nrea-vm` may fail closed on a bad signature or, with `--strict-runtime`, when a debugger is attached. That is not a promise of absolute protection.
- Do not claim a capability without a test and a status: Supported, Experimental, Planned, or Unsupported.
- Label every number MEASURED, MODELED, or NOT MEASURED. Do not invent benchmark results.
- Do not commit secrets, private keys, `.env` files, or personal paths. CI runs `python3 tools/secret_scan.py`.

## Development workflow

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 tools/secret_scan.py --worktree
python3 scripts/check-version-consistency.py
python3 scripts/validate-schemas.py
python3 scripts/test_validate_schemas.py
bash scripts/demo_60s.sh ./target/release/nrea
bash examples/validate-all.sh
python3 scripts/generate_charts.py
```

`tools/secret_scan.py` exit `1` means blocked content. Exit `2` means the scan could not complete. Only exit `0` is clean.

## What to update with a behavior change

- Tests for security-sensitive changes: path traversal, symlinks, dry-run, staging boundaries, signature checks, tamper detection, malformed input.
- [docs/PLATFORMS.md](docs/PLATFORMS.md) and [docs/support-matrix.md](docs/support-matrix.md) when support changes.
- [docs/LIMITATIONS.md](docs/LIMITATIONS.md) when a claim gets narrower or a gap is found.
- Example samples under `examples/` when a release format's developer path changes.
- Charts via `python3 scripts/generate_charts.py` when the committed measured JSON changes. Do not hand-edit numbers in `docs/charts/`.

## Good first issues

- Add a policy rule with positive and negative fixtures.
- Extend an example under `examples/` when a format's core scanner grows.
- Improve HTML report accessibility.
- Add a regression test for a documented troubleshooting case.

## License

By contributing you agree that your contributions are licensed under the MIT License.

## Conduct

See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Report security defects privately using [SECURITY.md](SECURITY.md).
