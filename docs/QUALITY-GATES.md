# Quality gates

This page records the gates that currently pass and the limitations that remain. Wave 2 independently re-ran the Linux gates on `17e9a4c`. Campaign-level G01–G25 evaluation: [V2-QUALITY-GATES.md](V2-QUALITY-GATES.md).

## Required commands

| Gate | Command | Result |
|---|---|---|
| Format | `cargo fmt --all -- --check` | Pass |
| Clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` | Pass |
| Tests | `cargo test --workspace --locked` | Pass (473 tests, 58 suites). Wave 2 re-ran this five consecutive times |
| Release build | `cargo build --release --workspace --locked` | Pass |
| Dependency audit | `cargo audit --deny warnings` | Pass after `ed25519-dalek` 3.0.0 / `curve25519-dalek` 5.1.0 |
| Workspace SBOM | `SOURCE_DATE_EPOCH=1700000000 python3 scripts/generate_workspace_sbom.py` | Pass (136 components) |

CI (`.github/workflows/ci.yml`) now runs format, Clippy, tests, and the CLI release build with `--locked`, generates the workspace CycloneDX SBOM, and adds a `dependency-audit` job.

## Functional gates

| Area | Evidence | Status |
|---|---|---|
| Exit codes | CLI documents 0 ok, 1 gate, 2 usage/IO, 3 incomplete (`crates/nrea-cli/src/main.rs:48-52`) | Pass |
| Config validation | `nrea.config.json` denies unknown fields and requires `schema_version` (`crates/nrea-cli/src/config.rs:16-17`) | Pass |
| SARIF export | `nrea scan --format sarif --output PATH` and legacy `--sarif`; SARIF 2.1.0 | Pass |
| HTML export | `nrea scan --format html --output PATH` and legacy `--html` | Pass |
| Protect formats | `nrea protect --format sarif\|html --format-output PATH`; dry-run uses predicted remaining findings | Pass |
| File SBOM | `nrea sbom` writes CycloneDX 1.5; deterministic when `SOURCE_DATE_EPOCH` is set | Pass |
| Dependency SBOM | `scripts/generate_workspace_sbom.py` from `cargo metadata --locked` | Pass |
| Deterministic scan JSON | Two scans match after clearing `generated_utc` (`crates/nrea-cli/tests/production.rs`) | Pass |
| Schema check | `nrea report` rejects unsupported scan `schema_version` | Pass |
| Malformed VM input | Truncated, junk, and oversized modules exit 2 without panic | Pass |
| Resource limits | Walk, JAR, PCK, pak, native, WASM, JSON, VM module/step/depth/scratch caps | Pass |
| Property-style tests | Bounded read property loop; opcode map round-trip; `fuzz_like.rs` malformed CLI/VM/policy inputs | Pass |
| VM correctness | `license.nrea` eval vs protected run (`benchmarks/performance/RESULTS.md`) | Pass |

## Test coverage added in this workstream

- `crates/nrea-cli/tests/production.rs`: format flags, dry-run SARIF, SBOM determinism, report schema, VM bounds, VM round-trip, asset policy, benchmark run bounds, scan JSON stability
- `crates/nrea-cli/tests/fuzz_like.rs`: malformed VM modules and scan formats
- Unit tests for bounded reads, jump bounds, opcode maps, big-endian ELF strip, oversized native binaries, policy-aware asset verify, and Unreal incomplete compressed/encrypted entries

Existing tests were kept. Unreal assertions that previously treated unread compressed entries as complete were updated to the fail-closed expectation.

## JSON schemas

Committed schemas in `schemas/` cover scan, verify, compare, benchmark, doctor, protect, plan, policy, config, assets, manifests, provenance, harden, SBOM, SARIF, and AI output. Valid and invalid examples live in `schemas/examples/`. Rust tests in `crates/nrea-cli/tests/schemas.rs` validate live CLI JSON. `python3 scripts/validate-schemas.py` now checks dedicated schemas, committed `scan-baseline.json`, and the example fixtures.

## Limitations

- `cargo-fuzz` and `proptest` are not part of the default gate. Current malformed-input coverage uses deterministic randomized tests.
- Allocator counts are not measured. Performance memory evidence is peak RSS.
- Hosted macOS and Linux aarch64 jobs remain smoke/full-test gates in CI; this workstream re-ran the Linux x86_64 gates locally.
- `nrea sbom` inventories release files. Dependency inventory is the workspace SBOM script.
- Debugger detection remains best-effort when the OS probe cannot run (P2-01).
- Compressed or encrypted Unreal pak contents are still unread; the scan now reports incomplete instead of complete.

## How to reproduce

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --workspace --locked
cargo audit --deny warnings
SOURCE_DATE_EPOCH=1700000000 python3 scripts/generate_workspace_sbom.py
python3 scripts/bench_performance.py --bin target/release/nrea --label after --write-results
```
