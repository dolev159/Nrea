# Troubleshooting

## Exit codes

| Code | Meaning | What to do |
|---|---|---|
| 0 | Gate passed | Read the JSON summary anyway if you need counts |
| 1 | Policy or verify gate failed | Open the report. Fix the findings, or the file was tampered |
| 2 | Usage or IO error | Check flags, missing files, and invalid JSON |
| 3 | Incomplete scan in strict mode | Read `completeness.notes`. Do not treat the tree as clean |

`nrea scan --fail-on high` exits 1 when any finding is high or critical, even if the scan itself succeeded.

## "protect failed" but the output exists

`protect` exits 1 when the staged copy still contains findings at the gate. That happens for PCK/pak entries, debuggable manifests, and leftover native metadata. Inspect `nrea-actions.json` and scan the output. The source directory was not modified.

## Keygen or verify says the path is unsafe

NREA rejects key and config paths whose ancestors are symlinks. Create the work directory and resolve it:

```bash
work="$(mktemp -d)"
work="$(cd "$work" && pwd -P)"
nrea keygen --out "$work/private.json" --public-out "$work/public.json"
```

## Scan is incomplete

Typical causes:

- a corrupt or encrypted PCK/pak
- a WASM custom section whose name is truncated
- a file larger than `max_file_read_bytes` (default 1 MiB) when content inspection was required
- a walk limit (`max_files`, `max_depth`, `max_total_bytes`)

Use `--fail-on-incomplete` in CI so exit 3 cannot be mistaken for a clean release. Config templates: [configs/README.md](../configs/README.md).

## Findings did not drop to zero

| Leftover | Fix |
|---|---|
| `NREA-PCK-*`, `NREA-PAK-*` | Rebuild the pack without the entry |
| `NREA-DBG-002` on a manifest or entitlements | Change the build setting |
| `NREA-NATIVE-*` after protect | Rebuild with symbols stripped; sealing is not virtualization |
| Packed APK/ASAR | Core scan does not open them. Run the Node adapter |

## Native binary was not inspected

The file needs a recognized suffix (`.exe`, `.dll`, `.elf`, `.so`, `.dylib`, `.macho`, `.o`, …) or a macOS bundle slot. A bare `my-game` ELF is opaque. See [PLATFORMS.md](PLATFORMS.md).

## `vm run` fails

- Pass the public key that matches the `--sign-key` used at protect time.
- The function name must be exported by the module.
- A flipped byte must fail. If it succeeds, stop and treat the module as untrusted.
- `--strict-runtime` fails closed when a debugger is attached. Run it without a tracer for functional checks.

## Config is rejected

- `schema_version` is the string `"1.0"`, not a number.
- `fail_on` is lowercase (`high`, not `HIGH`).
- `strict` is an `nrea init` preset, not a config `profile`. Profiles are `audit`, `standard`, `hardened`.
- Do not set unused fields to `null`. Omit them.
- Unknown fields fail closed.

## `nrea doctor` says python is missing

The CLI looks up `python`. `python3` is enough for the example scripts. Optional adapters are reported missing rather than clean.

## GitHub Actions

The reusable workflow [`.github/workflows/nrea-reusable-check.yml`](../.github/workflows/nrea-reusable-check.yml) builds the CLI and scans a directory. A leaky fixture is expected to fail the job. Point `path` at the release directory you intend to ship, not at a sample that contains sources on purpose.
