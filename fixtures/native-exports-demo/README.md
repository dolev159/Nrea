# NREA exported-symbol audit demo fixture (synthetic)

This directory contains first-party synthetic PE/ELF fixtures used to verify
NREA's bounded exported-symbol metadata inspection (`NREA-NATIVE-006` for PE
export directories and `NREA-NATIVE-007` for ELF `.dynsym`/`.dynstr` defined
exports). Every byte is generated deterministically by `build.py`; nothing is
compiled, linked, signed, executed, or extracted from a real product. No
personal paths, credentials, customer data, or third-party source code are
present.

## Committed fixture binaries

| Path | Synthetic shape | Intentional exposure / purpose |
| --- | --- | --- |
| `release/baseline/win/native-exports-pe.dll` | PE32+ with `.edata` export directory | Library `demo-pricing.dll` exports `DemoPricingEngine`, `ComputeQuote`, `InternalSeatRate` -> `NREA-NATIVE-006` (Low). |
| `release/stripped/win/native-exports-clean.dll` | PE32+ with `.text`/`.rdata`, no export directory | Clean control -> 0 native findings. |
| `release/baseline/linux/native-exports-elf.so` | ELF64 `ET_DYN` with linked `.dynsym`/`.dynstr` | Defined global/weak exports `DemoPricingEngine`, `ComputeQuote`, `SeatRateLookup`; undefined import `__libc_start_main` is skipped -> `NREA-NATIVE-007` (Low). |
| `release/stripped/linux/native-exports-clean.so` | ELF64 `ET_DYN` with only undefined dynamic imports | Clean stripped control (normal dynamic imports only) -> 0 native findings. |
| `release/corrupt/native-exports-bad-export.dll` | PE32+ with export-directory RVA `0x7fff0000` | Unmapped export directory -> scan incomplete (fail closed), no `NREA-NATIVE-006` finding. |
| `release/corrupt/native-exports-bad-dynsym.so` | ELF64 `.dynsym` linked to invalid section index `999` | Invalid `.dynstr` link -> scan incomplete (fail closed), no `NREA-NATIVE-007` finding. |

The fixtures are synthetic parser artifacts only and are not executable on any
platform. Rebuilding is deterministic:

```powershell
python fixtures/native-exports-demo/build.py
python fixtures/native-exports-demo/self-test.py
```

From the repository root, `python fixtures/native-exports-demo/build.py --report benchmarks/raw/native-exports-demo/build-info.json`
writes the deterministic fixture files plus sizes and SHA-256 hashes.

`self-test.py` verifies file presence, PE32+ export directory structure and
names, ELF64 `.dynsym`/`.dynstr` linkage and defined exports, clean controls,
malformed fixtures, and clean bytes (no drive/user/temp/repo absolute paths).
See `docs/native-auditing.md` for parser bounds, rules, and measured results.
