# Linux verification record — WSL2 Ubuntu 24.04 (2026-12-16 UTC)

Environment: WSL2 Ubuntu 24.04, kernel 6.18.58.1-microsoft-standard-WSL2 x86_64,
rustc 1.100.0, cargo 1.100.0. Repository accessed at `/mnt/d/Nrea`.

## Full test suite on Linux

Command: `wsl -e bash -lc "cd /mnt/d/Nrea && cargo test --workspace"`

All tests passed (same 49 tests as Windows):

- `nrea-cli` integration: 13 passed
- `nrea-cli` provenance: 4 passed
- `nrea-cli` security_extra: 10 passed
- `nrea-core` unit: 6 passed
- `nrea-integrity` unit: 5 passed
- `nrea-report` unit: 3 passed
- `nrea-scan` unit: 7 passed
- `nrea-benchmark` unit: 1 passed

## Clean-PATH standalone pipeline

Command: `wsl -e bash -lc "cd /mnt/d/Nrea && bash scripts/linux-e2e.sh"`

- Built release binary `target/release/nrea` (Linux x86_64, rustc 1.100.0).
- Copied binary + `fixtures/generic-release` into a fresh `/tmp/nrea-linux-XXXXXX` directory.
- Ran every command with `env -i PATH=` (empty environment, no toolchain on PATH):
  - `./nrea --version` → `nrea 0.1.0`
  - `./nrea doctor` → `nrea 0.1.0 on linux/x86_64`, all external tools `MISSING` (reported UNKNOWN)
  - `./nrea scan ./release` → 11 files, 2,605 bytes, 7 findings (high 3, medium 3, low 1), exit 1 (gate)
  - `./nrea protect ./release --output ./protected` → copied 5 files (1,034 bytes), removed 3,
    archived 3, manifest written, findings 7 → 0
  - `./nrea keygen` + `./nrea attest` + `./nrea verify ./protected --provenance --public-key` →
    `verify 'protected': OK (expected 5, verified 5, missing 0, modified 0, unexpected 0)` and
    `provenance: OK`
  - `./nrea compare` → files 11 → 5, bytes 2,605 → 1,034 (delta -1,571), findings 7 → 0
  - `./nrea ai benchmark` → baseline exposed 8/8, protected 1/8, deterministic oracle MEASURED
  - `./nrea verify ./release` (unsigned baseline) → exit 1 (no manifest)
- Result: `linux clean-PATH e2e OK`.

## Scope note

This verifies a clean, separate Linux user-space with no dependency on the Windows build environment
and an empty `PATH` at runtime. It is not a freshly provisioned physical machine or cloud VM; macOS is
not verified.
