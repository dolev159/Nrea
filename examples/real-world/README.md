# NREA real-world public application test lab

This directory is an independent, cloud-compatible laboratory of **12 original sample applications**. Each sample is MIT-licensed first-party code. Third-party runtimes such as Phaser, Electron, Godot, and the Android SDK are public tools fetched or installed at build time; they are not committed.

The older `examples/*` trees remain synthetic release-validation fixtures. This lab is separate: it builds real artifacts wherever the toolchain is available, runs application smoke tests, then runs `nrea scan`, `nrea protect --vm --sign-key`, `nrea verify --require-signature`, a 1-byte tamper check, and the smoke tests again.

## Honesty rules

- `manifest.json` in each project records license, provenance, toolchain versions, and `"artifact_type"`.
- `"real_compiled_build"` means this lab compiled or exported the artifact with a real toolchain.
- `"synthetic_layout_toolchain_unavailable"` is reserved for a documented fallback when a required engine is missing. A synthetic layout is never described as a genuine engine export.
- Compiled outputs stay under each project's `dist/` directory and are not committed.
- Godot samples use a genuine `--export-pack` PCK. Standalone Linux export templates were not required; smoke runs the exported pack with the Godot editor binary.
- The Android sample is a genuine `aapt`/`javac`/`dx`/`zipalign` APK. No emulator is required; smoke checks APK badging and runs the same rules on the desktop JVM.
- The Electron sample stages an unpacked `resources/app` layout. The Chromium runtime is installed at build time and is not copied into the NREA scan tree.
- After `protect --vm`, the WASM sample's original `.wasm` is replaced by a signed `.nreavm` module. The post-protect smoke test runs that module.
- `size_after_bytes` is the full protected tree, including NREA manifests and virtualized modules.

## Run

From the repository root:

```bash
cargo build --release --bin nrea
bash examples/validate-all.sh
bash examples/real-world/run-all.sh
```

`run-all.sh` writes machine-readable results to [`results.json`](results.json). `ensure-toolchains.sh` can fetch the pinned Godot 4.3 Linux editor into `.tools/` when `godot` is not already on `PATH`.

Required or optional toolchains:

| Sample | Toolchain used in the MEASURED run |
|---|---|
| 01, 02 | Godot 4.3.stable.official.77dcf97d8 |
| 03 | Node v22.24.0, TypeScript 5.6.3, Phaser 3.80.1 (MIT) |
| 04, 05 | rustc/cargo 1.100.1, `cargo build --release` |
| 06 | wat2wasm 1.0.34, Node v22.24.0 |
| 07 | Node v22.24.0, TypeScript 5.6.3, Electron 33.2.1 (MIT) |
| 08 | .NET SDK 8.0.428, `dotnet publish -c Release` |
| 09 | Android SDK platform 23, build-tools 29.0.3, OpenJDK 21 |
| 10 | Node v22.24.0, TypeScript 5.6.3 |
| 11 | g++/gcc 13.3.0 |
| 12 | javac/java 21.0.13 |

## Samples

| ID | Application | Kind |
|---|---|---|
| 01 | Ridge Courier | Godot 2D platformer + genuine `--export-pack` PCK |
| 02 | Packwright | Godot inventory demo + genuine `--export-pack` PCK |
| 03 | Orbit Garden | Phaser/TypeScript browser game + source maps |
| 04 | Tideclock | Rust CLI-verifiable game loop |
| 05 | Folio Index | Rust desktop CLI utility |
| 06 | Prism Gate | WAT compiled to real `.wasm` + JS loader |
| 07 | Harbor Notes | Electron app source + unpacked packaged layout |
| 08 | Quote Desk | .NET / C# application |
| 09 | Pocket Grove | Android app + genuine APK |
| 10 | Atlas Board | TypeScript web app + `.map` files |
| 11 | Cask Meter | C++ utility compiled with debug symbols |
| 12 | Ledger Bee | Java application compiled with `javac`/`jar` |

## MEASURED results

MEASURED on this Linux x86_64 checkout, 2026-12-20, `nrea 1.3.1`. All 12 samples were genuine compiled or exported builds. Every sample passed smoke before NREA, signed verify, 1-byte tamper rejection, and smoke after protection.

| ID | Artifact | Findings before → after | Smoke before / after | Tamper | Size before → after (bytes) | Smoke ms before / after |
|---|---|---|---|---|---|---|
| 01 | real_compiled_build, genuine Godot PCK | 3 → 0 | PASS / PASS | detected | 4901 → 275938 | 184 / 178 |
| 02 | real_compiled_build, genuine Godot PCK | 3 → 0 | PASS / PASS | detected | 6536 → 277590 | 178 / 178 |
| 03 | real_compiled_build | 7 → 0 | PASS / PASS | detected | 1187085 → 1456653 | 47 / 50 |
| 04 | real_compiled_build | 7 → 2 | PASS / PASS | detected | 8797830 → 4841017 | 17 / 17 |
| 05 | real_compiled_build | 7 → 2 | PASS / PASS | detected | 9447147 → 5172330 | 17 / 15 |
| 06 | real_compiled_build | 5 → 0 | PASS / PASS | detected | 1640 → 9712 | 46 / 22 |
| 07 | real_compiled_build | 7 → 0 | PASS / PASS | detected | 5659 → 275555 | 42 / 43 |
| 08 | real_compiled_build | 7 → 0 | PASS / PASS | detected | 91577 → 352548 | 100 / 85 |
| 09 | real_compiled_build, genuine APK | 6 → 0 | PASS / PASS | detected | 5111 → 275496 | 56 / 55 |
| 10 | real_compiled_build | 7 → 0 | PASS / PASS | detected | 4862 → 274651 | 42 / 41 |
| 11 | real_compiled_build | 9 → 3 | PASS / PASS | detected | 32668 → 292823 | 14 / 15 |
| 12 | real_compiled_build | 6 → 2 | PASS / PASS | detected | 3625 → 274131 | 58 / 58 |

Notes from the MEASURED run:

- Native Rust and C++ leftovers after protection are residual native metadata findings, not a failed smoke test. The stripped binaries still ran `--self-test`.
- Java leftovers after protection are JAR-internal debug/source findings. `protect` does not rewrite JAR contents.
- Phaser `vendor/phaser.min.js` is larger than the default scan content-read limit, so that one file is reported as incompletely inspected. Findings still dropped from 7 to 0.
- `examples/validate-all.sh` remained `ALL EXAMPLES: PASS` on the same tree.

Reproduce with `bash examples/real-world/run-all.sh`. Compact evidence: [`results.json`](results.json).
