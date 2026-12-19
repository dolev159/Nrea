# Release-validation integrations

These guides describe what NREA does today for each platform. They match the original samples under [`examples/`](../../examples/README.md).

| Platform | Guide | Sample |
|---|---|---|
| Unity | [unity.md](unity.md) | `examples/unity/` |
| Unreal Engine | [unreal.md](unreal.md) | `examples/unreal/` |
| Godot | [godot.md](godot.md) | `examples/godot/` |
| Electron | [electron.md](electron.md) | `examples/electron/` |
| WebAssembly | [wasm.md](wasm.md) | `examples/wasm/` |
| Rust | [rust.md](rust.md) | `examples/rust/` |
| .NET | [dotnet.md](dotnet.md) | `examples/dotnet/` |
| JavaScript / TypeScript | [javascript.md](javascript.md) | `examples/javascript/` |
| Android | [android.md](android.md) | `examples/android/` |
| Windows, Linux, macOS | [native.md](native.md) | `examples/native-linux/`, `examples/native-windows/`, `examples/native-macos/` |

## Shared pipeline

```bash
cargo build --release -p nrea-cli
export PATH="$PWD/target/release:$PATH"
work="$(mktemp -d)"
work="$(cd "$work" && pwd -P)"
nrea --no-config scan fixtures/sample-game --fail-on high --json "$work/scan.json"
nrea --no-config keygen --out "$work/private.json" --public-out "$work/public.json"
nrea --no-config protect fixtures/sample-game --output "$work/protected" --vm --sign-key "$work/private.json"
nrea --no-config attest "$work/protected" --sign-key "$work/private.json"
nrea --no-config sbom "$work/protected" --output "$work/sbom.json"
nrea --no-config verify "$work/protected" --public-key "$work/public.json" --require-signature --provenance
```

`scan --fail-on high` exits 1 on `fixtures/sample-game` because that tree is leaky on purpose. After protect, the sample-game rescan is clean. `attest` writes a signed local provenance envelope. `sbom` writes a CycloneDX file inventory.

Credential detection is exercised by `bash examples/check_extras.sh`. The sample assignment is generated in a temp directory so the repository secret scanner does not treat a committed file as a live credential.

`protect` never modifies the source directory. `--vm` virtualizes `.nrea`, `// nrea-vm` JavaScript, and the documented WASM subset. For ELF, PE, and Mach-O files with recognized names, it strips debug and non-dynamic symbol metadata where safe and writes `nrea-native-integrity.json`. That is not native code virtualization.

If findings remain after protect, they are usually inside archives NREA does not rewrite (`.pck`, `.pak`, `.asar`, `.apk`) or inside compiled binaries (debug sections, `android:debuggable`, entitlements). Fix those in the build, then scan again.

Remediation by rule:

| Rule | What to do |
|---|---|
| `NREA-SRC-001` | Stop shipping source. Rebuild the public artifact from the release configuration. |
| `NREA-MAP-001` | Disable source maps, or keep them on a private symbol server. Deleting a sidecar does not remove an inline `sourceMappingURL` data URL. |
| `NREA-DBG-001` | Do not copy `.pdb`, `.debug`, `.sym`, or `.dSYM` into the public tree. |
| `NREA-CFG-001` | Remove development configs (`config/dev.json`, `*.Development.json`). |
| `NREA-DOC-001` | Keep design notes out of the release. |
| `NREA-SEC-*` | Rotate the credential. Do not ship it in any form. |
| `NREA-INT-001` | Write and sign an integrity manifest with `nrea protect --sign-key`. |
| `NREA-NATIVE-001`–`007` | Rebuild with symbols stripped. Native sealing is not virtualization. |
| `NREA-PCK-*` / `NREA-PAK-*` | Rebuild the pack without the leaked entry. NREA does not rewrite these archives. |
| `NREA-WASM-001` | Drop the WASM `name` custom section if public diagnostics are not required. |
| `NREA-DBG-002` | Turn off `android:debuggable`, `get-task-allow`, and Node `--inspect` in production builds. |

Further reading: [troubleshooting](../TROUBLESHOOTING.md), [migration](../MIGRATION.md), [limitations](../LIMITATIONS.md).
