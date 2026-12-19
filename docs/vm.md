# Custom bytecode VM (`nrea-vm`)

NREA virtualizes selected critical logic into a signed, encrypted bytecode module and runs it
with a small interpreter. This is one layer in the defense stack. It raises the cost of static
inspection. It does not make client-side logic impossible to reverse.

## What gets virtualized

`nrea protect --vm` looks for:

- `.nrea` DSL modules
- JavaScript files marked with `// nrea-vm`
- supported WASM modules that use the documented i32 subset

Each source is compiled to IR, flattened, encoded with a per-build opcode map, encrypted with
AES-256-GCM through `nrea-assets`, and signed with Ed25519.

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

## Honest limits

- Only the documented DSL, marked JS subset, and WASM i32 subset are virtualized.
- Native game engines, full JavaScript, and arbitrary WASM are out of scope.
- A determined analyst with a debugger and the runtime can still study the interpreter.
- Keep license authority, secrets, and economy rules on a server you control.
