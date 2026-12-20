# Engineering status

Audit date: 2026-12-19  
Baseline: `c124bc48414fc299e5226a1e8824e1537e0f630f` (workspace 1.2.0)  
Owner: workstream A (phases 1, 5, and 6)

This document records a source audit of the current tree, the defects that were confirmed, and the remaining backlog. Findings are taken from crate sources, CLI wiring, tests, and lockfile evidence. README claims were treated as unverified until the corresponding code and tests were read.

## Method

- Read every workspace crate, CLI command, dependency declaration, cryptographic call site, `unsafe` block, error path, and test suite.
- Confirmed defects with file and line evidence, then fixed every confirmed P0 and P1 item in owned paths.
- Re-ran `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, `cargo build --release --workspace --locked`, and `cargo audit --deny warnings`.

Severity:

| Level | Meaning |
|---|---|
| P0 | Incorrect security result, crash, or data loss on supported inputs |
| P1 | Fail-open completeness, resource-limit gap, crypto/API misuse, or CLI contract break |
| P2 | Hardening, schema, or platform gap that does not currently produce a silent success |
| P3 | Cleanup, unused surface, or documentation drift |

## Workspace inventory

| Crate | Role |
|---|---|
| `nrea-core` | Policy, bounded filesystem helpers, JSON uniqueness, report model |
| `nrea-scan` | Directory, JAR, Godot PCK, Unreal pak/IoStore, native, and WASM auditing |
| `nrea-plan` | Read-only protection planner |
| `nrea-integrity` | SHA-256 manifests, Ed25519 signing, provenance |
| `nrea-protect` | Staged copy/remove/archive pipeline |
| `nrea-report` | JSON, SARIF 2.1.0, HTML dashboard |
| `nrea-benchmark` | Functional and AI Shield exposure oracle |
| `nrea-harden` | JavaScript and .NET hardening adapters |
| `nrea-assets` | Asset manifests, AES-256-GCM envelopes, key rotation |
| `nrea-vm` | Bytecode virtualizer, runtime, native debug/symbol strip |
| `nrea-cli` | `nrea` binary and exit codes 0/1/2/3 |

CLI commands audited: `init`, `doctor`, `keygen`, `scan`, `plan`, `protect`, `vm`, `harden`, `assets`, `attest`, `verify`, `compare`, `benchmark`, `sbom`, `report`, `ai`, `completions`.

Cryptography in use:

- SHA-256 (`sha2`) for manifests, asset hashes, and VM checksums
- Ed25519 (`ed25519-dalek` 3.0.0 / `curve25519-dalek` 5.1.0) for manifests, provenance, assets, VM modules, and native seals
- AES-256-GCM (`aes-gcm` 0.11) for asset envelopes and VM module payloads
- SHA-1 (`sha1`) only for Unreal pak index integrity checks

`unsafe` appears only in `crates/nrea-vm/src/guards.rs` for debugger detection (`libc::getpid`, `libc::proc_pidinfo`, `MaybeUninit::assume_init`, `IsDebuggerPresent`).

No `todo!` or `unimplemented!` macros remain in crate sources.

## P0

No P0 defect was confirmed on the baseline or on the current tree.

## Fixed P1 defects

| ID | Evidence | Root cause | Fix | Acceptance |
|---|---|---|---|---|
| P1-01 | `crates/nrea-core/src/fsutil.rs:65-98` | `read_text_bounded` previously returned truncated text for oversized files | Fail closed on oversize, symlink, and non-regular files | `read_text_bounded_fails_closed_on_oversize_and_non_files`, property loop at `fsutil.rs:811` |
| P1-02 | `crates/nrea-core/src/policy.rs:583-588` | Policy serialization failure emitted `{}` | Emit an explicit error object | Callers cannot treat a failed serialize as a valid empty policy |
| P1-03 | `crates/nrea-assets/src/lib.rs:456-493` | Asset verify walked with default limits and ignored policy excludes | `verify_asset_manifest_with_policy` uses the same walk options as manifest build | `verify_uses_policy_excludes_and_limits`; CLI `assets verify --policy` (`main.rs:1197-1219`) |
| P1-04 | `crates/nrea-cli/src/main.rs:2352-2366` | `assets verify` skipped config/policy loading | Config applies to asset verify | Policy excludes honored end-to-end (`production.rs` `assets_verify_honors_policy_excludes`) |
| P1-05 | `crates/nrea-vm/src/opcode.rs:12` | Unprotected eval used a 2e6 step budget while the protected runtime used 1e6 | Shared `MAX_STEPS = 1_000_000` | Eval and run share the same budget (`ir.rs:223`, `runtime.rs:54`) |
| P1-06 | `crates/nrea-vm/src/opcode.rs:15-22`, `ir.rs:372`, `runtime.rs:190` | Out-of-range jumps were treated as function return | `check_jump` rejects targets past `code_len` | `jump_past_end_is_an_error_not_a_return` (`ir.rs:694`) |
| P1-07 | `crates/nrea-vm/src/opcode.rs:198-208` | Opcode maps were accepted without a bijection check | `from_bytes` validates the map | `from_bytes_rejects_non_bijective_maps` |
| P1-08 | `crates/nrea-vm/src/module.rs:24,145-148`; `crates/nrea-cli/src/main.rs:1460-1484` | CLI read VM modules without a size cap | 64 MiB module cap on open and CLI read | `vm_inspect_rejects_malformed_and_oversized_modules` |
| P1-09 | `crates/nrea-vm/src/runtime.rs:36,363` | Protected runtime re-decoded bytecode on every dispatch | Decode each function once per run | Runtime still fail-closes on decode/jump errors |
| P1-10 | `crates/nrea-vm/src/native.rs:177-189` | Native harden skipped files larger than 256 MiB | Oversized ELF/PE/Mach-O candidates error | `oversized_native_binary_fails_closed` |
| P1-11 | `crates/nrea-vm/src/native.rs:230-236` | Big-endian ELF strip was a silent no-op | Strip honors `EI_DATA`; unknown encodings fail | `elf_strip_supports_big_endian` |
| P1-12 | `crates/nrea-scan/src/unreal.rs:1189-1193` | Compressed/encrypted pak entries left `incomplete = false` | Uninspected entries mark the pak audit incomplete | `encoded_entry_encryption_and_compression_are_skipped` |
| P1-13 | `crates/nrea-scan/src/unreal.rs` read/budget paths | Successful pak parse ignored text read errors and budget skips | Those paths set `incomplete` | Existing budget and v10/v11 tests expect incomplete |
| P1-14 | `crates/nrea-scan/src/jar.rs:331-341` | ZIP header consistency was skipped when entry count exceeded 10,000 | Consistency check always runs after the archive-size cap | Oversized archives cannot skip header validation |
| P1-15 | `crates/nrea-scan/src/scan.rs:584-590` | Oversized source maps were not recorded as skipped content | Oversized maps set `content_skipped` | Scan completeness stays false when map content is unread |
| P1-16 | `crates/nrea-benchmark/src/ai.rs:91-97,141-158` | Partial walks and unreadable marker files were treated as not exposed | Fail closed as exposed/incomplete | Marker oracle cannot report a clean result after a truncated walk |
| P1-17 | `crates/nrea-cli/src/main.rs:893-907` | Protect dry-run SARIF/HTML used the before-scan | Dry-run formats use predicted remaining findings | `protect_format_sarif_html_and_dry_run_uses_predicted_findings` |
| P1-18 | `crates/nrea-cli/src/main.rs:123-128,171-176,649-690` | Scan/protect lacked `--format sarif` / `--format html` | `--format` plus `--output` / `--format-output` | `scan_format_sarif_and_html_match_legacy_flags` |
| P1-19 | `crates/nrea-cli/src/main.rs:1817-1820` | `nrea sbom` always wrote a wall-clock timestamp | Timestamp only when `SOURCE_DATE_EPOCH` is set | `sbom_is_deterministic_with_source_date_epoch` |
| P1-20 | `crates/nrea-cli/src/main.rs:1911-1915` | `nrea report` accepted any scan `schema_version` | Reject unsupported versions with exit 2 | `report_rejects_unsupported_schema_version` |
| P1-21 | `crates/nrea-cli/src/main.rs:1697-1704` | `benchmark --runs` was unbounded | Parser accepts 1..=50 | `benchmark_runs_are_bounded` |
| P1-22 | `crates/nrea-integrity/src/manifest.rs:175-189,258` | Signing-key files ignored schema/algorithm; manifest build skipped path validation | Reject unsupported key metadata; `validate_rel` on inventory paths | `load_signing_key_rejects_unsupported_schema_and_algorithm` |
| P1-23 | `Cargo.lock` (`curve25519-dalek` 4.1.3) | RUSTSEC-2026-0620 affected the Ed25519 stack | Upgrade to `ed25519-dalek` 3.0.0 and `curve25519-dalek` 5.1.0 | `cargo audit --deny warnings` exits 0 |
| P1-24 | Workspace `Cargo.toml` | No declared MSRV; CI omitted `--locked` and dependency audit | `rust-version = "1.88"`; CI `--locked`, cargo-audit, workspace SBOM | Documented in `docs/QUALITY-GATES.md` |

G-01 (`require_signature` without a trusted key) was already fail-closed on the baseline (`crates/nrea-integrity/src/manifest.rs:608-611`, `crates/nrea-assets/src/lib.rs:817-821`).

## Remaining backlog

| ID | Severity | Evidence | Root cause | Owner | Acceptance |
|---|---|---|---|---|---|
| P2-01 | P2 | `crates/nrea-vm/src/guards.rs:30-38,59,71` | Debugger probe returns false when `/proc` or `proc_pidinfo` fails | nrea-vm | Strict runtime fails closed when the probe cannot run |
| P2-02 | P2 | `crates/nrea-vm/src/module.rs:189-191` | AES key is XOR-wrapped with a header nonce; this is obfuscation | nrea-vm | Documented limitation remains; confidentiality still depends on AES-GCM plus signature |
| P2-03 | P2 | `crates/nrea-scan/src/jar.rs` | ZIP central directory was parsed before the entry cap | nrea-scan | **Implemented in Wave 1A:** `zip_preflight` runs before `ZipArchive::new`; `max_archive_entries` is a policy limit |
| P2-04 | P2 | `crates/nrea-scan/src/unreal.rs:5-9,1387-1390` | Compressed/encrypted pak payloads are not decompressed or decrypted | nrea-scan | Completeness is false (fixed); content findings still require an uncompressed unencrypted entry |
| P2-05 | P2 | `crates/nrea-scan/src/unreal_iostore.rs` | IoStore auditing reports container flags; `.ucas` chunk payloads are unread | nrea-scan | Documented experimental adapter limitation |
| P2-06 | P2 | `schemas/` | Dedicated verify/compare/benchmark/doctor schemas were missing | nrea-cli | **Implemented in Wave 1A.** Wave 2 wired those schemas into `scripts/validate-schemas.py` |
| P2-07 | P2 | `crates/nrea-report/src/sarif.rs` | First finding title/remediation won for a repeated `ruleId` | nrea-report | **Implemented in Wave 1A:** rule metadata is chosen from a stable sort |
| P2-08 | P2 | `crates/nrea-vm/src/native.rs` | Native verify hashed listed artifacts and did not re-walk for extra native files | nrea-vm | **Implemented in Wave 1A:** unexpected native files fail verification |
| P2-09 | P2 | Debugger/runtime docs vs implementation | Strict debugger checks are best-effort on unsupported OS targets | nrea-vm | Unsupported targets fail closed when strict runtime is requested |
| P3-01 | P3 | `crates/nrea-cli/Cargo.toml:32-33` | `sha2`/`hex` are unused by the CLI library sources; integration tests still import them | nrea-cli | Move test-only deps or keep them with a recorded reason |
| P3-02 | P3 | Test suite | Randomized/property loops exist; `proptest`/`cargo-fuzz` are not wired | workspace | Optional dedicated fuzz targets without weakening current tests |
| P3-03 | P3 | `docs/cli-reference.md` | `--format` / `--format-output` are implemented; CLI reference is owned by a later documentation pass | docs | Reference lists the new flags after the three workstream PRs merge |
| P3-04 | P3 | `nrea sbom` | Built-in SBOM is a file inventory; workspace dependency SBOM is `scripts/generate_workspace_sbom.py` | nrea-cli | Keep both inventories labeled by scope |

## Performance notes

Measured results live in `benchmarks/performance/RESULTS.md`. Optimizations landed for correctness and bounded work (Godot secret-regex cache, single VM decode, shared step budget). Wall-clock deltas versus the baseline binary are within run-to-run noise on this machine and are recorded as measurements.

## Phase 1 acceptance

| Criterion | Status |
|---|---|
| Every crate, CLI command, dependency, crypto path, unsafe block, error path, and test suite reviewed | Done |
| Prioritized backlog with file:line evidence, root cause, owner, and acceptance criteria | Done |
| All confirmed P0 and P1 defects fixed | Done |
| Remaining items recorded honestly as P2/P3 | Done |
