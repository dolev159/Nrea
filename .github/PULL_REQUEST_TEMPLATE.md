## Summary

## Tests / evidence
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `python3 tools/secret_scan.py --worktree`
- [ ] `python3 scripts/validate-schemas.py` (if reports or schemas changed)
- [ ] `bash scripts/demo_60s.sh ./target/release/nrea` (if CLI behavior or the demo changed)
- [ ] `bash examples/validate-all.sh` (if examples or scanner behavior changed)
- [ ] `python3 scripts/generate_charts.py` (if committed measurement JSON changed)
- [ ] Documented commands were run and match the text

## Claims
- [ ] Capability claims match `docs/PLATFORMS.md` / `docs/support-matrix.md` (Supported / Experimental / Planned).
- [ ] Every benchmark number is labelled MEASURED, MODELED, or NOT MEASURED.
- [ ] Native handling is described as stripping plus a signed integrity manifest, not native virtualization, unless a new implementation and test prove otherwise.

## Defensive boundaries
- [ ] No malware concealment, analyzer disruption, hidden prompt injection, DRM bypass, or kernel components.
- [ ] No real secrets, keys, emails, or personal paths in tracked files.
