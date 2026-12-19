## Summary

## Tests / evidence
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `python tools/secret_scan.py --all`
- [ ] `python scripts/validate-schemas.py` (if reports/schemas changed)

## Defensive boundaries
- [ ] No malware concealment, anti-VM, analyzer disruption, hidden prompt injection, DRM bypass, or kernel components. `nrea-vm` debugger and integrity checks fail closed and do not claim absolute protection.
- [ ] No real secrets, keys, emails, or personal paths in tracked files.
- [ ] Capability claims match `docs/support-matrix.md` (Supported/Experimental/Planned) and every benchmark number is labelled MEASURED/MODELED/NOT MEASURED.
