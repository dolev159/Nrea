# Windows, Linux, and macOS native releases

Status: **Supported** for metadata auditing of PE, ELF, and Mach-O files with recognized names or macOS bundle slots. **Not supported:** native code virtualization, disassembly, or rewriting loadable segments when stripping would move them.

## What NREA does

| Platform | Sample | Scanner |
|---|---|---|
| Linux | `examples/native-linux/` | ELF `.debug*` and `.symtab` on `*.elf` |
| Windows | `examples/native-windows/` | PE debug sections, COFF symbols, CodeView PDB path |
| macOS | `examples/native-macos/` | Mach-O DWARF / `LC_SYMTAB` inside `*.app`, plus `get-task-allow` |

`nrea protect --vm` then:

- strips debug and non-dynamic symbols where the rewrite does not relocate loadable segments
- writes `nrea-native-integrity.json` and an Ed25519 signature
- `nrea verify` fails closed if a sealed native artifact changes

The CLI prints `native hardening: stripped debug/symbol metadata where safe and wrote a signed integrity manifest (not native lifting)`.

## Samples

```bash
bash examples/native-linux/validate.sh
bash examples/native-windows/validate.sh
bash examples/native-macos/validate.sh
```

MEASURED on Linux, `nrea 1.2.0`:

| Sample | Findings |
|---|---|
| Linux | 6 → 2 |
| Windows synthetic PE | 7 → 1 |
| macOS synthetic bundle | 7 → 3 |

Remaining findings are metadata the stripper could not clear, or posture flags such as `get-task-allow` that require a rebuild.

## Remediation

1. Build release binaries with debug info stripped (`gcc -s`, MSVC without `/DEBUG`, `strip` on macOS).
2. Keep PDBs and dSYMs on a private symbol server.
3. Do not ship entitlements with `get-task-allow`.
4. Sign the staged directory and verify it before upload.
