# Windows native release-validation sample

Authorized first-party sample for NREA. All files are synthetic. No real credentials or third-party game binaries are included.

## What this sample demonstrates

- Release artifact inspection with `nrea scan`
- Accidental source, source-map, debug-symbol, and development-config exposure
- Staged `nrea protect --vm` with an Ed25519-signed manifest
- Signed verification and fail-closed tamper detection

The `.exe` is a synthetic PE32+ parser fixture with a CodeView PDB path, a `.debug` section, and a COFF symbol table. It is not a runnable Windows program. Native sealing is stripping plus a signed integrity manifest, not virtualization.

A leftover native metadata finding can remain if a debug section cannot be stripped safely.

## Validate

From the repository root, after `cargo build --release -p nrea-cli`:

```bash
python3 examples/build_artifacts.py
bash examples/native-windows/validate.sh
```

MEASURED on this Linux checkout with `nrea 1.2.0`: scan findings **7 → 1** after `protect --vm`, signed verify OK, one-byte tamper of `lantern.dat` FAIL.

## Manual commands

```bash
work="$(mktemp -d)"
work="$(cd "$work" && pwd -P)"
nrea --no-config scan examples/native-windows/release --fail-on high
nrea --no-config keygen --out "$work/private.json" --public-out "$work/public.json"
nrea --no-config protect examples/native-windows/release --output "$work/protected" --vm --sign-key "$work/private.json"
nrea --no-config verify "$work/protected" --public-key "$work/public.json" --require-signature
```

`scan --fail-on high` exits 1 on this leaky sample. `protect` exits 1 when high findings remain in the staged copy.

Use a private directory whose ancestors are not symlinks. On macOS, resolve `TMPDIR` with `pwd -P`.
