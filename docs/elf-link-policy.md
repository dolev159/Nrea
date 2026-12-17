# Linux linker policy replay (EXPERIMENTAL, development only)

This standalone Rust example checks whether a fresh build carries the expected linker **indicators**. Use it alongside [the native build recipe](native-hardening.md) and the metadata audit. It does not run the file, change it, or alter `nrea scan` findings. It is not included in published CLI binaries.

```sh
cargo run --quiet -p nrea-scan --example elf_policy -- path/to/program
cargo test -p nrea-scan --example elf_policy
```

| Exit | JSON `status` | Interpretation |
|---|---|---|
| 0 | `pass` | All selected indicators present; no writable and executable load segment observed. |
| 1 | `findings` | Check the individual booleans. Compare the final link command and packaged artifact, not just compile flags. |
| 2 | `incomplete` | Wrong arguments, IO failure, unsupported layout or inconsistent metadata. No policy conclusion. |

Policy requires an explicit non-executable GNU stack request, a nonempty GNU RELRO segment and immediate binding (`DT_BIND_NOW`, `DF_BIND_NOW` or `DF_1_NOW`). It checks load flags independently. Missing stack metadata is not evidence of an executable stack, but does not pass this explicit policy. Check the build system's final link flags, including `-Wl,-z,relro,-z,now,-z,noexecstack` on compatible toolchains, then repeat functional tests.

Scope: little-endian ELF64 x86-64 or AArch64 `ET_EXEC`/`ET_DYN` with load and dynamic metadata. Regular files up to 64 MiB, at most 1,024 program headers, dynamic table up to 64 KiB. No section table required. Use immutable build outputs under trusted parent directories. This is not a loader, a full ELF validator, a measurement of effective page permissions, a guarantee of RELRO coverage, or an authenticity check. Static binaries without dynamic metadata are unsupported.

## Reproduce the compiler comparison

On Linux x86-64, provide a trusted Zig compiler and Python with `pyelftools` (replay only). The checker itself uses the Rust standard library. The script builds only the repository's synthetic quote fixture and runs only the two native builds, never an arbitrary inspected binary.

```sh
out=$(mktemp -d)
rustc --edition=2021 crates/nrea-scan/examples/elf_policy.rs -o "$out/elf_policy"
python3 scripts/elf-link-replay.py "$(command -v zig)" "$out/elf_policy"
```

[MEASURED raw results](../benchmarks/raw/native-demo/elf-link-policy.json): Zig 0.14.1, pyelftools 0.33. The checker agreed with the separate parser on all four indicators in each of three builds. Both x86-64 builds passed [the existing functional and equivalence checks](../fixtures/native-demo/tests/test-quote.sh) and had the same SHA-256 and size (9,472 bytes). Explicit flags did **not** improve the observed defaults. The AArch64 cross-build (8,592 bytes) passed the metadata policy. AArch64 execution, startup, performance and security outcomes: NOT MEASURED. Next: run the functional suite on native Arm hardware.
