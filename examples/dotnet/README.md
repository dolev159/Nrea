# .NET release-validation sample

Authorized first-party sample for NREA. All files are synthetic. No real credentials or third-party game binaries are included.

## What this sample demonstrates

- Release artifact inspection with `nrea scan`
- Accidental source, source-map, debug-symbol, and development-config exposure
- Staged `nrea protect --vm` with an Ed25519-signed manifest
- Signed verification and fail-closed tamper detection

This sample is a synthetic publish layout: Development settings, PDB, shipped `.cs`, and notes. It is not a real `dotnet publish` output. The optional MSBuild integration lives in `integrations/dotnet/`.

`nrea harden --adapter dotnet-obfuscar` is a separate optional step and needs Obfuscar on PATH.

## Validate

From the repository root, after `cargo build --release -p nrea-cli`:

```bash
python3 examples/build_artifacts.py
bash examples/dotnet/validate.sh
```

MEASURED on this Linux checkout with `nrea 1.2.0`: scan findings **5 → 0** after `protect --vm`, signed verify OK, one-byte tamper of `harbor.dat` FAIL.

## Manual commands

```bash
work="$(mktemp -d)"
work="$(cd "$work" && pwd -P)"
nrea --no-config scan examples/dotnet/release --fail-on high
nrea --no-config keygen --out "$work/private.json" --public-out "$work/public.json"
nrea --no-config protect examples/dotnet/release --output "$work/protected" --vm --sign-key "$work/private.json"
nrea --no-config verify "$work/protected" --public-key "$work/public.json" --require-signature
```

`scan --fail-on high` exits 1 on this leaky sample. `protect` exits 1 when high findings remain in the staged copy.

Use a private directory whose ancestors are not symlinks. On macOS, resolve `TMPDIR` with `pwd -P`.
