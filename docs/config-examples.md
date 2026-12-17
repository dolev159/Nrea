# Fix a project config error

Use a trusted `nrea.config.json` in the working directory. A minimal example with explicit defaults:

```json
{
  "schema_version": "1.0",
  "profile": "standard",
  "fail_on": "high"
}
```

Run `nrea scan release --config nrea.config.json --json scan.json` on your own build directory.
An invalid config stops the command with exit `2`; correct the named field and rerun. A policy finding
can instead give exit `1` after a successful scan. Do not disable project policy to make CI pass.

| Input | Correction |
|---|---|
| `"schema_version": 1.0` | Use a JSON string, `"1.0"`, not a number. |
| `"fail-on": "HIGH"` | The CLI uses `--fail-on high`; JSON uses `"fail_on": "high"`. |
| `"profile": "strict"` | `strict` is an initialization preset, not a profile. Run `nrea init --list-presets` and review the generated policy before using it. |
| `"profile": "custom"` | Omit `profile` and set `"policy": "policies/release.json"` to select a reviewed policy relative to the config file. |
| `"policy": null` | Omit unused optional fields. Do not leave empty paths or null values. |

[CLI precedence and presets](cli-reference.md) · [Config schema](../schemas/config.schema.json).
The field-specific hints are development changes, not a promise about older binaries.
