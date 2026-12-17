# Windows DLL export contract

**Experimental, unreleased.** `nrea scan` reports PE export metadata; this separate offline
build gate compares a DLL against the architecture, names and ordinals you intended to ship.
Keep those expectations in a reviewed build configuration, not in the candidate DLL. Use it on
stable outputs from your own build, before signing and publishing. It never loads the library.

Install `pefile==2024.8.26` (MIT) into a separate Python environment. From the repository root:

```sh
python integrations/windows/dll_contract.py dist/quote.dll --machine x64 \
  --export 7:quote --export 8:revision
```

A successful run prints JSON with `ok`, `machine` and `exports`. Only exit 0 passes. A rejected
contract or file exits 1 with a fixed reason code; invalid CLI usage exits 2. Treat any tool error
as incomplete, not as assurance. No key, secret or customer information belongs in the arguments.

Use a module definition file at link time to specify the public API, for example:

```text
LIBRARY quote
EXPORTS
    quote @7
    revision @8
```

Check the final DLL too: an extra export in a source file or a changed ordinal can violate the
contract even if an import library and a consumer still link. Preserve existing published ordinals.
The policy requires a matching DLL basename, `x86`, `x64` or `arm64` machine and corresponding
PE format, and an exact dense set of unique named exports pointing into file-backed executable
sections. It deliberately rejects data, forwarders, ordinal-only exports, holes, aliases sharing an
ordinal, non-C identifiers and decorated names. It does not check calling convention, prototypes,
function bodies, loader behavior, Authenticode, or code identity. It is not a general PE validator.
Limits: 128 MiB per file, 96 sections, 4 MiB declared export directory, 4,096 exports and 255 ASCII
characters per name. Use a trusted build directory; `pefile` parser internals and concurrent
writers are outside these bounds.

## Reproduce

```sh
python integrations/windows/test_dll_contract.py -v
python integrations/windows/replay_dll.py /path/to/zig
```

The tests use the repository's synthetic PE fixtures. The replay compiles first-party C in a
temporary directory with Zig's Clang and links DLLs with `lld-link /Brepro`. Each target uses the
same object for all variants. It links a separate consumer for the baseline, public contract and
swapped ordinals, then checks its import table. No Windows program is run.

[MEASURED results](../../benchmarks/raw/native-exports-demo/windows-contract.json) on Linux,
Zig 0.14.1, Python 3.12.16, pefile 2024.8.26: on each of x86, x64 and ARM64, the public build
passed and the extra-name, swapped-ordinal, ordinal-only, data and forwarder variants failed for
the expected reasons. Named exports went from three to two. The public and baseline executable
section hashes and file sizes were unchanged within each architecture. Each of the nine linked
consumers imported both intended names. Two runs produced identical JSON. This measures API
surface, **not secrecy**: unexported code may remain. Windows runtime compatibility and overhead
are NOT MEASURED; run a native integration suite before release.
