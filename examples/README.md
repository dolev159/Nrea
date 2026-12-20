# NREA examples

Original, authorized sample release artifacts for release-validation. These trees are synthetic. They are not real Unity, Unreal, Godot, Electron, Android, or store builds.

| Sample | Path | What `nrea scan` sees |
|---|---|---|
| Unity | `examples/unity/` | Player layout, PDB, C# source, dev config, synthetic PE |
| Unreal Engine | `examples/unreal/` | Loose sources/PDB plus a synthetic `.pak` |
| Godot | `examples/godot/` | Loose files plus a format-2 `.pck` |
| Electron | `examples/electron/` | Unpacked `resources/app` tree |
| WebAssembly | `examples/wasm/` | WASM `name` section, TypeScript, source map |
| Rust | `examples/rust/` | Debug ELF, shipped `src/main.rs` |
| .NET | `examples/dotnet/` | Development settings, PDB, C# source |
| JavaScript/TypeScript | `examples/javascript/` | Source map, `.ts`, marked `// nrea-vm` logic |
| Android | `examples/android/` | Unpacked manifest/assets; packed APK/AAB for the adapter |
| Linux native | `examples/native-linux/` | `gcc -g` ELF |
| Windows native | `examples/native-windows/` | Synthetic PE with CodeView PDB path |
| macOS native | `examples/native-macos/` | Synthetic Mach-O app bundle and dSYM placeholder |
| Real-world lab | `examples/real-world/` | 12 original buildable applications; see that directory's README |

## Run everything

```bash
cargo build --release -p nrea-cli
bash examples/validate-all.sh
```

`validate-all.sh` also runs `examples/check_extras.sh`: generated credential detection, the Android APK/AAB adapter, the virtualized WASM `score_gate`, SBOM output, and provenance verification.

Each sample scans a leaky release, stages a signed `protect --vm` copy, verifies the signature, and checks that a one-byte tamper fails closed.

Wave 2 independently re-ran `bash examples/validate-all.sh` with `nrea 1.3.1` on 2026-12-20: `ALL EXAMPLES: PASS`. Finding deltas matched the sample READMEs. Those README MEASURED lines still name `nrea 1.2.0` because that is the version used for the original recording.

Native `.exe` / ELF / Mach-O handling is debug-symbol stripping plus a signed integrity manifest. It is not native code virtualization. Selected `.nrea`, `// nrea-vm` JavaScript, and supported WASM modules are the inputs that become `.nreavm` bytecode.

Manual commands in each sample README assume `nrea` is on `PATH`:

```bash
cargo build --release -p nrea-cli
export PATH="$PWD/target/release:$PATH"
```

Integration guides: [`docs/integrations/`](../docs/integrations/README.md).
