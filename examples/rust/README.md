# Rust release-validation sample

Authorized first-party sample for NREA. All files are synthetic. No real credentials or third-party game binaries are included.

## What this sample demonstrates

- Release artifact inspection with `nrea scan`
- Accidental source, source-map, debug-symbol, and development-config exposure
- Staged `nrea protect --vm` with an Ed25519-signed manifest
- Signed verification and fail-closed tamper detection

The sample ships a debug ELF named `lantern-cli.elf` so native metadata auditing runs. Native handling is symbol/debug stripping plus a signed integrity manifest. It is not native code virtualization.

Rebuild with `python3 examples/build_artifacts.py` (needs `rustc`).

## Validate

From the repository root, after `cargo build --release -p nrea-cli`:

```bash
python3 examples/build_artifacts.py
bash examples/rust/validate.sh
```

MEASURED on this Linux checkout with `nrea 1.2.0`: scan findings **6 → 2** after `protect --vm`, signed verify OK, one-byte tamper of `lantern.dat` FAIL.

## Manual commands

```bash
work="$(mktemp -d)"
work="$(cd "$work" && pwd -P)"
nrea --no-config scan examples/rust/release --fail-on high
nrea --no-config keygen --out "$work/private.json" --public-out "$work/public.json"
nrea --no-config protect examples/rust/release --output "$work/protected" --vm --sign-key "$work/private.json"
nrea --no-config verify "$work/protected" --public-key "$work/public.json" --require-signature
```

`scan --fail-on high` exits 1 on this leaky sample. `protect` exits 1 when high findings remain in the staged copy.

Use a private directory whose ancestors are not symlinks. On macOS, resolve `TMPDIR` with `pwd -P`.
