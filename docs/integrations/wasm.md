# WebAssembly release validation

Status: **Experimental** for WASM metadata scanning. **Supported** for virtualizing the documented i32/i64 subset with `nrea protect --vm`.

## What NREA inspects

Core module framing and recognized custom section names:

| Rule | Section |
|---|---|
| `NREA-WASM-001` | `name` |
| `NREA-WASM-002` | `.debug_*` / `.zdebug_*` |
| `NREA-WASM-003` | `sourceMappingURL` / `external_debug_info` |

The scanner does not validate instructions or execute the module.

## Sample

```bash
bash examples/wasm/validate.sh
bash examples/check_extras.sh
```

MEASURED on Linux, `nrea 1.2.0`: **6 → 0** findings. After `protect --vm`, `nrea vm run` of `score.wasm.nreavm` with `--func score_gate` returns `7`.

## Remediation

1. Strip the `name` section when diagnostics are not required.
2. Keep DWARF/source maps off the public CDN.
3. Virtualize only the documented subset. Arbitrary WASM stays out of the VM.
