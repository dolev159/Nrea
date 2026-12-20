# Known limitations

NREA raises the cost of accidental exposure and of casual static reading. It does not make a client impossible to analyze.

## Protection limits

- Selected `.nrea`, `// nrea-vm` JavaScript, and a documented WASM subset are virtualized. Full JavaScript, arbitrary WASM, Unity/Unreal/Godot players, and general native binaries are not.
- ELF/PE/Mach-O handling is debug/symbol stripping plus an Ed25519 integrity manifest. It is not native lifting.
- `protect` does not rewrite `.pck`, `.pak`, `.asar`, `.apk`, or `.aab` contents. Findings inside those containers remain until the pack is rebuilt.
- `protect` does not clear `android:debuggable` or `get-task-allow`. Those require a new build.
- Stripping can leave a native metadata finding when a section cannot be removed without moving loadable segments.
- Obfuscation (`nrea harden`) did not stop reconstruction of small synthetic functions in prior measured runs.
- A signed manifest detects file changes at rest. It does not detect a debugger, a hook, or a memory dump of a running process, except for the VM's optional `--strict-runtime` debugger check on virtualized modules.
- Secrets that must stay secret cannot live in the client. Keep signing private keys, license authority, entitlement decisions, pricing, and game-economy rules on a server you control. Client-side checks are tamper evidence, not a confidentiality boundary. See [server isolation](server-isolation.md).

## Detection limits

- Built-in secret detection is regex-based. It misses encoded or novel credentials and can flag placeholders.
- The labelled NREA vs BLA corpora were written by the NREA authors. The 19/19 result and the BLA 3.10.15 F1 1.00 versus 0.857 result are not independent accuracy.
- The 1,423-case scanner corpus is also first-party and synthetic. MEASURED recall is 0.954712 because 37 independent-policy source-exposure cases sit outside NREA's default JS/Godot globs. Precision on that corpus is 1.0.
- An empty ELF `.gnu_debuglink` name can mark native inspection incomplete. Wave 2 reproduced this on Cask Meter after `protect --vm`; the scan is not reported as fully clean.
- Public-corpus finding counts are not precision or recall. The MDN WebAssembly scan remains incomplete because `other-examples/simple.wasm` is not a core v1 module. Phaser completes when `max_file_read_bytes` is raised to 64 MiB.
- WASM inspection checks framing and custom section names, not instruction validity.
- Packed APK/AAB/ASAR inspection is an experimental Node adapter, not the Rust CLI.

## Measurement limits

- The historical five-target blind LLM score (plaintext 70%, obfuscated 70%, VM 0%) included a predicate component that scored 0 unless the wording matched the ground truth exactly. Current headline scoring uses functional equivalence. On the 100-program suite, the static extractor recovered 100/100 plaintext and obfuscated programs and 0/100 sealed VM modules. A live frontier LLM run on that suite is NOT MEASURED.
- VM entropy and opcode-map measurements are static. They do not measure an analyst who debugs the interpreter with the key in memory.
- Large-build timings are single-machine synthetic trees, not production games.
- Human analyst studies are NOT MEASURED.
- There is no independent third-party security audit.

## Operational limits

- The CLI needs a real path for keys. macOS `/var` is often a symlink; resolve it with `pwd -P`.
- `nrea doctor` looks for `python`, not `python3`.
- Config and baseline files are trusted. A committed baseline can hide findings.
- Exit `1` after `protect` can mean the staged copy still has high findings. That is a gate, not a crash.
