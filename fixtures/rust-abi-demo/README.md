# One Rust quote fixture, two WebAssembly runtimes

Use the [same expected totals](cases.json) for the native ELF replay and for Rust compiled to
WebAssembly. Each row is `[tier, seats, expected_cents]`; `-1` means an invalid quote. The
cases exercise discount boundaries, tier limits and unsigned inputs crossing the i32 boundary.
They are public compatibility examples, not held-out research cases.

## Reproduce on Linux x86-64

From the checkout root use Rust with a working host linker, the matching `wasm32-unknown-unknown`
standard library, Node.js and an isolated Python environment. With rustup, add the target via
`rustup target add wasm32-unknown-unknown`. The replay needs neither Cargo downloads nor npm.

```sh
work=$(mktemp -d)
python3 -m venv "$work/venv"
. "$work/venv/bin/activate"
python -m pip install --only-binary=:all: --require-hashes -r scripts/rust-wasm-requirements.txt
python scripts/rust-wasm-check.py > "$work/wasm.json"
python scripts/rust-abi-check.py > "$work/elf.json"
```

Both scripts compile and execute only [quote.rs](quote.rs) from the trusted checkout, with
outputs in temporary directories. The Wasm replay also compiles NREA's [metadata reader](../../crates/nrea-scan/src/wasm.rs)
directly. It checks the public function list, compares name and reference counts with V8,
checks `.debug_info` presence separately from aggregate debug counts, and compares each engine's
answers to the known totals. A missing dependency, unexpected section behavior or wrong result
is a failed replay, not a pass.

## Recorded result

MEASURED with `python scripts/rust-wasm-check.py`: [raw results and tool versions](../../benchmarks/raw/rust-abi-demo/wasm-runtime.json).
The optimization level and API were held constant. `quote_cents` was the only exported function.

| Rust flag | Bytes | Name sections | Debug sections | V8 | Wasmtime |
|---|---:|---:|---:|---:|---:|
| `-Cdebuginfo=2` | 3,871 | 1 | 6 | 13/13 | 13/13 |
| `-Cdebuginfo=0` | 474 | 1 | 0 | 13/13 | 13/13 |

Turning off debug information did not remove the name section. The counts are sections, not
identifiers. See the [rule definitions](../../docs/wasm-protection.md#built-in-metadata-check)
and [native ELF results](../../benchmarks/raw/rust-abi-demo/replay.json). These are repeated
checks on the same small fixture. Browser or game-engine execution, AI reconstruction, runtime
overhead and confidentiality are **NOT MEASURED** here.
