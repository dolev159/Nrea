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
- Secrets that must stay secret cannot live in the client.

## Detection limits

- Built-in secret detection is regex-based. It misses encoded or novel credentials and can flag placeholders.
- The labelled NREA vs BLA corpus was written by the NREA authors. The 19/19 result is not independent accuracy.
- Public-corpus finding counts are not precision or recall. Phaser and MDN scans were incomplete.
- WASM inspection checks framing and custom section names, not instruction validity.
- Packed APK/AAB/ASAR inspection is an experimental Node adapter, not the Rust CLI.

## Measurement limits

- The blind LLM score (plaintext 70%, obfuscated 70%, VM 0%) includes a predicate component that scores 0 unless the wording matches the ground truth exactly. Magic constants and passing inputs were recovered on plaintext and obfuscated tiers and not on the VM tier.
- VM entropy and opcode-map measurements are static. They do not measure an analyst who debugs the interpreter with the key in memory.
- Large-build timings are single-machine synthetic trees, not production games.
- Human analyst studies are NOT MEASURED.
- There is no independent third-party security audit.

## Operational limits

- The CLI needs a real path for keys. macOS `/var` is often a symlink; resolve it with `pwd -P`.
- `nrea doctor` looks for `python`, not `python3`.
- Config and baseline files are trusted. A committed baseline can hide findings.
- Exit `1` after `protect` can mean the staged copy still has high findings. That is a gate, not a crash.
