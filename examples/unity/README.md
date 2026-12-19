# Unity release-validation sample

Authorized first-party sample for NREA. All files are synthetic. No real credentials or third-party game binaries are included.

## What this sample demonstrates

- Release artifact inspection with `nrea scan`
- Accidental source, source-map, debug-symbol, and development-config exposure
- Staged `nrea protect --vm` with an Ed25519-signed manifest
- Signed verification and fail-closed tamper detection

This is a synthetic Windows-player layout, not a real Unity Editor export. `protect` stages away loose sources, PDBs, dev configs, and notes. Packed player data is not rewritten. One native metadata finding can remain on the synthetic PE after stripping.

Existing Unity Editor package: `integrations/unity/`. Real-engine evidence lives in `docs/unity-hardening.md`.

## Validate

From the repository root, after `cargo build --release -p nrea-cli`:

```bash
python3 examples/build_artifacts.py
bash examples/unity/validate.sh
```

MEASURED on this Linux checkout with `nrea 1.2.0`: scan findings **8 → 1** after `protect --vm`, signed verify OK, one-byte tamper of `LanternQuest.dat` FAIL.

## Manual commands

```bash
work="$(mktemp -d)"
work="$(cd "$work" && pwd -P)"
nrea --no-config scan examples/unity/release --fail-on high
nrea --no-config keygen --out "$work/private.json" --public-out "$work/public.json"
nrea --no-config protect examples/unity/release --output "$work/protected" --vm --sign-key "$work/private.json"
nrea --no-config verify "$work/protected" --public-key "$work/public.json" --require-signature
```

`scan --fail-on high` exits 1 on this leaky sample. `protect` exits 1 when high findings remain in the staged copy.

Use a private directory whose ancestors are not symlinks. On macOS, resolve `TMPDIR` with `pwd -P`.
