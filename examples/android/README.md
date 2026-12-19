# Android release-validation sample

Authorized first-party sample for NREA. All files are synthetic. No real credentials or third-party game binaries are included.

## What this sample demonstrates

- Release artifact inspection with `nrea scan`
- Accidental source, source-map, debug-symbol, and development-config exposure
- Staged `nrea protect --vm` with an Ed25519-signed manifest
- Signed verification and fail-closed tamper detection

The unpacked `release/` tree is what `nrea scan` inspects, including a text `AndroidManifest.xml` with `android:debuggable="true"`. Packed `.apk` / `.aab` files are opaque to the core CLI; use `node integrations/android/scan-apk.mjs` for archive internals. `protect` does not rewrite the manifest, so the debuggable finding remains until the build is fixed.

`examples/android/release-apk/lantern.apk` and `lantern.aab` are synthetic ZIP samples for the adapter. The AAB manifest is a minimal protobuf at `base/manifest/AndroidManifest.xml`.

```bash
node integrations/android/scan-apk.mjs examples/android/release-apk
```

MEASURED adapter result: 10 findings, exit 1. Both archives report the debuggable manifest.

## Validate

From the repository root, after `cargo build --release -p nrea-cli`:

```bash
python3 examples/build_artifacts.py
bash examples/android/validate.sh
```

MEASURED on this Linux checkout with `nrea 1.2.0`: scan findings **6 → 1** after `protect --vm`, signed verify OK, one-byte tamper of `lantern.dat` FAIL.

## Manual commands

```bash
work="$(mktemp -d)"
work="$(cd "$work" && pwd -P)"
nrea --no-config scan examples/android/release --fail-on high
nrea --no-config keygen --out "$work/private.json" --public-out "$work/public.json"
nrea --no-config protect examples/android/release --output "$work/protected" --vm --sign-key "$work/private.json"
nrea --no-config verify "$work/protected" --public-key "$work/public.json" --require-signature
```

`scan --fail-on high` exits 1 on this leaky sample. `protect` exits 1 when high findings remain in the staged copy.

Use a private directory whose ancestors are not symlinks. On macOS, resolve `TMPDIR` with `pwd -P`.
