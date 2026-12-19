# Unreal Engine release-validation sample

Authorized first-party sample for NREA. All files are synthetic. No real credentials or third-party game binaries are included.

## What this sample demonstrates

- Release artifact inspection with `nrea scan`
- Accidental source, source-map, debug-symbol, and development-config exposure
- Staged `nrea protect --vm` with an Ed25519-signed manifest
- Signed verification and fail-closed tamper detection

`nrea scan` inspects Unreal `.pak` index paths when the footer magic is present. It does not decrypt, extract, or rewrite pak contents. Findings inside the pak remain after `protect` because the archive is copied as a runtime file.

IoStore `.utoc` metadata is inspected when magic matches. Real Unreal Editor packaging is NOT MEASURED in this example.

## Validate

From the repository root, after `cargo build --release -p nrea-cli`:

```bash
python3 examples/build_artifacts.py
bash examples/unreal/validate.sh
```

MEASURED on this Linux checkout with `nrea 1.2.0`: scan findings **7 → 3** after `protect --vm`, signed verify OK, one-byte tamper of `LanternGame/Content/Data/Balance.json` FAIL.

## Manual commands

```bash
work="$(mktemp -d)"
work="$(cd "$work" && pwd -P)"
nrea --no-config scan examples/unreal/release --fail-on high
nrea --no-config keygen --out "$work/private.json" --public-out "$work/public.json"
nrea --no-config protect examples/unreal/release --output "$work/protected" --vm --sign-key "$work/private.json"
nrea --no-config verify "$work/protected" --public-key "$work/public.json" --require-signature
```

`scan --fail-on high` exits 1 on this leaky sample. `protect` exits 1 when high findings remain in the staged copy.

Use a private directory whose ancestors are not symlinks. On macOS, resolve `TMPDIR` with `pwd -P`.
