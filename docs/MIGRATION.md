# Migration guide

## From a directory you already ship

1. Copy [configs/nrea.config.json](../configs/nrea.config.json) or run `nrea init --preset game` (or `app`).
2. Scan the release directory you upload, not the source tree. This copy-paste sequence uses the leaky sample, which exits 1 on scan:

   ```bash
   cargo build --release -p nrea-cli
   export PATH="$PWD/target/release:$PATH"
   work="$(mktemp -d)"
   work="$(cd "$work" && pwd -P)"
   nrea --no-config scan fixtures/sample-game --fail-on high --json "$work/scan.json"
   nrea --no-config keygen --out "$work/private.json" --public-out "$work/public.json"
   nrea --no-config protect fixtures/sample-game --output "$work/protected" --sign-key "$work/private.json"
   nrea --no-config verify "$work/protected" --public-key "$work/public.json" --require-signature
   ```

   Replace `fixtures/sample-game` with the directory you upload.

3. Fix high findings (sources, maps, PDBs, dev configs, notes).
4. Keep the private key outside the repo.
5. Re-run protect and verify after the fixes.

6. Add `--vm` only for `.nrea`, `// nrea-vm` JavaScript, and supported WASM. It also seals recognized native binaries. It does not virtualize the whole game.

## From NREA 1.1 to 1.2

- `nrea protect --vm` and `nrea vm compile|run|eval|inspect` are new. Older releases had no bytecode VM.
- `protect --vm` writes `nrea-native-integrity.json` when it seals ELF/PE/Mach-O files. `verify` checks that manifest. This is stripping plus a signature, not native lifting.
- Historical 1.2.0 note: that release printed `nrea 1.2.0`. Current workspace and published `v1.3.1` print `nrea 1.3.1`.
- Policy and config schema stay `1.0`. Existing `nrea.policy.json` and `nrea.config.json` files still load.
- `.env.example` is a hard negative for development-config detection. Real `.env` files are still findings.

## From unsigned manifests

`protect` without `--sign-key` writes an unsigned manifest. `verify --require-signature` then fails. For any release you want to authenticate, pass `--sign-key` and verify with an out-of-band `--public-key`.

The `strict` preset sets `protect.sign_manifest` and `verification.require_signature`. Generate keys before the first signed protect.

## CI

Replace an ad-hoc script with the reusable workflow:

```yaml
jobs:
  nrea:
    uses: dolev159/Nrea/.github/workflows/nrea-reusable-check.yml@main
    with:
      path: dist/release
      fail-on: high
```

Or call the composite action in `integrations/github-actions/`.

Turn on incomplete-scan failure in CI with `configs/nrea.config.ci.json` or `--fail-on-incomplete`.

## What not to migrate

- Do not point `scan` at your source repository and expect a clean result. The scanner is for release artifacts.
- Do not commit `private.json`.
- Do not treat a green scan of an unpacked tree as a green scan of the packed APK, ASAR, PCK, or pak.
