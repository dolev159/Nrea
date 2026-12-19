# Custom bytecode VM (`nrea-vm`)

NREA virtualizes selected critical logic into a signed, encrypted bytecode module and runs it
with a small interpreter. This is one layer in the defense stack. It raises the cost of static
inspection. It does not make client-side logic impossible to reverse.

## What gets virtualized

`nrea protect --vm` looks for:

- `.nrea` DSL modules
- JavaScript files marked with `// nrea-vm`
- supported WASM modules that use the documented i32/i64 subset

Each source is compiled to IR, flattened, encoded with a per-build opcode map, encrypted with
AES-256-GCM through `nrea-assets`, and signed with Ed25519.

The VM supports i64 arithmetic, bitwise, and comparison operations; linear scratch memory
(`memory`, `mem_load8` / `mem_store8`, `mem_load32` / `mem_store32`, `mem_load64` /
`mem_store64`, `mem_copy`, `mem_fill`, `mem_grow`); and multi-function call frames.

## Native binary hardening

When `nrea protect --vm` stages a release, ELF, PE, and Mach-O artifacts are also processed:

- debug and non-dynamic symbol metadata are stripped where the rewrite does not relocate
  loadable segments
- an Ed25519-signed integrity manifest (`nrea-native-integrity.json`) is written
- `nrea verify` fails closed if a sealed native artifact is modified

This is binary stripping plus signed integrity sealing. It is **not** native x86_64/ARM64
lifting, and it is not bytecode virtualization of machine code. Selected `.nrea`, marked JS,
and supported WASM modules are the inputs that become `.nreavm` bytecode.

## Runtime checks

The interpreter fails closed when:

- the Ed25519 signature does not match
- AES-GCM authentication fails
- the self-checksum does not match
- `--strict-runtime` is set and a debugger is attached (Linux `TracerPid`, macOS
  `proc_pidinfo` / `PROC_FLAG_TRACED`, Windows `IsDebuggerPresent`)

## Commands

```bash
nrea vm compile fixtures/sample-game/logic/license.nrea --output /tmp/license.nreavm --sign-key private.json
nrea vm eval fixtures/sample-game/logic/license.nrea --func check_license --arg 424242
nrea vm run /tmp/license.nreavm --func check_license --arg 424242 --public-key public.json
nrea vm inspect /tmp/license.nreavm --public-key public.json
```

`nrea vm eval` is the unprotected oracle. Protected and unprotected runs must return the same
value. A single flipped byte in the sealed module must fail closed.

Reproduce the static-analysis measurements with:

```bash
python scripts/benchmark_vm_resistance.py --nrea ./target/release/nrea --builds 100
```

Results: [`benchmarks/vm-resistance.md`](../benchmarks/vm-resistance.md).

## Honest limits

- Only the documented DSL, marked JS subset, and WASM i32/i64 subset are virtualized.
- Native engines, full JavaScript, and arbitrary WASM are out of scope.
- Native `.exe` / ELF / Mach-O files are stripped and sealed; they are not lifted into the VM.
- A determined analyst with a debugger and the runtime can still study the interpreter.
- Keep license authority, secrets, and economy rules on a server you control.
