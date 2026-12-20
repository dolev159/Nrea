# 06 — Prism Gate (WebAssembly)

Original MIT WAT module compiled with `wat2wasm` to a real `.wasm` file, plus a Node/JS loader.

The module stays inside the NREA i32 WASM subset so `nrea protect --vm` can virtualize it. After protection the original `.wasm` is replaced by a signed `.nreavm` module and the smoke test runs that module.

```bash
bash examples/real-world/06-wasm-app/build.sh
bash examples/real-world/06-wasm-app/smoke.sh examples/real-world/06-wasm-app/dist/release before
```
