# Supported platforms

Statuses: **Supported** (implemented and exercised), **Experimental** (implemented with known gaps), **Unsupported** (not implemented). The long evidence table is [support-matrix.md](support-matrix.md).

## Hosts that run the CLI

| Host | Status | Notes |
|---|---|---|
| Linux x86_64 | Supported | CI and the examples in this checkout |
| Linux aarch64 | Supported in CI smoke | `v2.1.0` publishes `nrea-linux-aarch64`; CI runs tests and CLI smoke |
| macOS arm64 | Supported in CI smoke | `TMPDIR` must be a real path (`pwd -P`); `v2.1.0` publishes `nrea-macos-aarch64` |
| macOS x86_64 | Cross-built in CI | Runtime on Intel hardware is NOT MEASURED for 2.1.0 |
| Windows x86_64 | Supported in CI | `windows-smoke` runs `cargo test --workspace --locked` and a CLI smoke test. Wave 2 local validation ran on Linux x86_64 |

## Release formats

| Format | Core `nrea scan` | `protect` rewrites it | Virtualization |
|---|---|---|---|
| Loose release directory | Supported | Removes/archives prohibited loose files | `.nrea`, marked JS, supported WASM |
| Unity player folder | Supported as a directory | Loose files only | Not the player binary |
| Unreal `.pak` index | Experimental, unencrypted magic | No | No |
| Godot `.pck` v1/v2/v4 | Supported, read-only | No | No |
| Electron unpacked `resources/app` | Supported | Loose files | Marked JS only |
| Electron `app.asar` | Unsupported in the core CLI | No | No |
| WASM core module | Experimental metadata | Replaced when the subset compiles | Documented i32/i64 subset |
| Rust / C ELF `*.elf` `*.so` | Supported metadata | Strip + signed seal with `--vm` | Not native code |
| Windows PE `*.exe` `*.dll` | Supported metadata | Strip + signed seal with `--vm` | Not native code |
| macOS Mach-O in `*.app` | Supported metadata | Strip + signed seal with `--vm` | Not native code |
| .NET publish folder | Supported as a directory | Loose PDBs, sources, dev configs | Not IL |
| JavaScript / TypeScript tree | Supported | Loose sources and maps | `// nrea-vm` files |
| Android unpacked tree | Supported text/manifest rules | Does not rewrite the manifest | No |
| Android APK / AAB | Experimental Node adapter | No | No |

## Examples verified on this checkout

`bash examples/validate-all.sh` with `nrea 1.3.1` on Linux x86_64 passed for Unity, Unreal, Godot, Electron, WASM, Rust, .NET, JavaScript/TypeScript, Android, and Windows/Linux/macOS native samples during the Wave 2 independent review. Before/after counts in each sample README were originally recorded with `nrea 1.2.0`; the Wave 2 rerun matched those finding deltas. Those samples are synthetic. They do not replace a real engine export. The separate [real-world lab](../examples/real-world/README.md) builds 12 original applications.

## Recognized native filenames

Native metadata inspection runs for `.exe`, `.dll`, `.sys`, `.elf`, `.out`, `.so`, versioned `.so.N`, `.dylib`, `.macho`, `.bundle`, `.o`, and macOS bundle executables. A debug ELF named without one of those suffixes is not inspected.
