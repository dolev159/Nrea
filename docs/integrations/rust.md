# Rust release validation

Status: **Supported** for release-directory scanning and ELF metadata when the binary uses a recognized extension (`.elf`, `.so`, `.o`, or a versioned `.so.N`).

## What NREA does

- Flags shipped `.rs` sources, debug sidecars, and development configs
- Reports ELF `.debug*` sections and `.symtab`
- With `protect --vm`, strips debug/symbol metadata where safe and signs `nrea-native-integrity.json`

It does not lift Rust or native machine code into the bytecode VM. Mark selected logic as `.nrea` or supported WASM if you want virtualization.

## Sample

```bash
python3 examples/build_artifacts.py
bash examples/rust/validate.sh
examples/rust/release/lantern-cli.elf --self-test
```

MEASURED on Linux, `nrea 1.2.0`: **6 → 2** findings. Remaining findings are native metadata that stripping did not fully clear on this build.

## Remediation

1. `cargo build --release` and do not copy `target/debug`.
2. Strip the shipping binary in the build (`strip` or a release profile) and keep debug files private.
3. Scan the directory that you actually upload.
