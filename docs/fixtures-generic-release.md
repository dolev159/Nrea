# Generic release fixture (synthetic)

A tiny synthetic release directory for generic release auditing with Nrea. Nothing here is a real product, binary or credential.

## Contents

| Path | Purpose |
|---|---|
| `bin/demo-app.txt` | Launcher placeholder script. |
| `README.txt` | Runtime-facing readme shipped with the release. |
| `assets/level1.dat` | Public synthetic level asset. |
| `assets/private-design.dat` | Synthetic proprietary asset intended to be marked sensitive by policy. |
| `config/settings.json` | Production-shaped settings. |
| `lib/libdemo.so.txt` | Placeholder binary-ish library description. |
| `src/main.c` | Source file shipped accidentally (intentional exposure). |
| `debug/app.pdb` | Fake PDB placeholder left in the release (intentional exposure). |
| `app.js.map` | Source map with embedded `sourcesContent` (intentional exposure). |
| `config/settings.Development.json` | Development config with a synthetic `demoMarker` placeholder (not a real credential). |
| `docs/design-notes.md` | Internal design notes left in the release (intentional exposure). |

## Example policy

`nrea init --dir <policy-dir> --profile hardened` writes a full starter `nrea.policy.json`. A trimmed custom policy for this fixture looks like this (omitted sections fall back to defaults):

```json
{
  "schema_version": "1.0",
  "name": "generic-release-fixture",
  "profile": "custom",
  "assets": {
    "sensitive_globs": [
      "**/private-design.dat"
    ]
  },
  "protect": {
    "archive_debug_symbols": true,
    "archive_source_maps": true,
    "remove_source_files": true,
    "remove_dev_configs": true,
    "remove_internal_docs": true,
    "archive_sensitive_assets": true,
    "remove_prohibited_globs": [
      "**/*.pdb",
      "**/*.map",
      "**/src/**"
    ]
  },
  "verification": {
    "fail_on": "high",
    "require_signature": false
  }
}
```

The default asset policy already marks `assets/private-design.dat` as sensitive (`**/*private*`, `**/private-design*`), and `protect` archives it into the private archive folder next to the staged output instead of copying it into the public output.

## Pipeline usage

Run from the repository root (`out/` is scratch output, not part of the fixture):

```sh
# Audit the release (exit 1 when findings reach the profile's fail-on gate)
nrea scan fixtures/generic-release --profile standard

# Stage a protected copy (standard profile writes an unsigned manifest)
nrea protect fixtures/generic-release --output out/generic-release-protected --profile standard

# Verify the staged copy against its manifest
nrea verify out/generic-release-protected

# Hardened profile: sign the manifest with a keypair from `nrea keygen --out out/keys/nrea-signing-key.json --public-out out/keys/nrea-public-key.json`
nrea protect fixtures/generic-release --output out/generic-release-hardened --profile hardened --sign-key out/keys/nrea-signing-key.json
nrea verify out/generic-release-hardened --public-key out/keys/nrea-public-key.json
```
