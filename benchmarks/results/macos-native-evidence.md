# Native macOS evidence (MEASURED)

Generated: `2026-12-20T13:50:00Z`  
Commit: `079da2cba198a015a0987566ef6119309b0bcd76`  
Measurement: **MEASURED** on one Apple Silicon virtual Mac. Synthetic fixtures only.  
Machine-readable record: [`macos-native-evidence.json`](macos-native-evidence.json)  
Reproduce: `bash scripts/run_macos_native_evidence.sh`

Hardware serial number, hardware UUID, and provisioning UDID were observed locally and omitted from this committed record.

## 1. Environment and hardware inventory

| Command | Exit | Observed output |
| --- | --- | --- |
| `sw_vers` | 0 | `ProductName: macOS` / `ProductVersion: 26.6.2` / `BuildVersion: 25G83` |
| `uname -a` | 0 | `Darwin Apple-Virtual-Machine-1.local 25.6.0 Darwin Kernel Version 25.6.0: Fri Jul 31 19:16:43 PDT 2026; root:xnu-12377.161.14~5/RELEASE_ARM64_VMAPPLE arm64` |
| `sysctl -n machdep.cpu.brand_string` | 0 | `Apple M4 Pro (Virtual)` |
| `system_profiler SPHardwareDataType` summary | 0 | Model Name `Apple Virtual Machine 1`; Model Identifier `VirtualMac2,1`; Chip `Apple M4 Pro (Virtual)`; 6 cores; 12 GB |
| `clang --version` | 0 | `Apple clang version 21.0.0 (clang-2100.4.1.1)` target `arm64-apple-darwin25.6.0` |
| `xcodebuild -version` | 0 | `Xcode 27.2` / `Build version 27B52` |

The VM default toolchain was `rustc 1.94.1 (e408947bf 2026-03-25)` / `cargo 1.94.1 (29ea6fb6a 2026-03-24)`.  
`cargo test --workspace` on that toolchain exited **101**:

```text
error: rustc 1.94.1 is not supported by the following package:
  sysinfo@0.40.5 requires rustc 1.95
```

`Cargo.toml` and `Cargo.lock` were left unchanged. The successful build used rustup stable:

```text
rustc 1.100.1 (20ddd0171 2026-11-25)
cargo 1.100.1 (3acc79c0c 2026-11-05)
```

## 2. Full native macOS build and test suite

### Default `TMPDIR` (`/var/folders/...`, `/var` -> `/private/var`)

```text
COMMAND: cargo test --workspace
START_UTC: 2026-12-20T13:46:39Z
END_UTC: 2026-12-20T13:46:56Z
EXIT: 101
```

First suite `nrea-assets` unittests: **6 passed; 17 failed; 0 ignored**. Failures reported `path '...' contains a symlink or reparse point at '/var'`. Cargo stopped fail-fast, so later suites were not executed in this default-`TMPDIR` run.

NREA documents this platform behavior: CLI smoke and CI use canonical temporary paths because symlink ancestors are rejected.

### Canonical `TMPDIR` (documented macOS CI practice)

```text
COMMAND: TMPDIR=/private/var/folders/bk/tfnwp0_s16x7q640h3lzyb940000gn/T cargo test --workspace
START_UTC: 2026-12-20T13:47:15Z
END_UTC: 2026-12-20T13:47:36Z
EXIT: 0
```

**58 suites, 476 passed, 0 failed, 0 ignored.**

| Suite | Passed | Failed | Ignored |
| --- | ---: | ---: | ---: |
| nrea-assets lib | 23 | 0 | 0 |
| nrea-benchmark lib | 5 | 0 | 0 |
| nrea-cli main | 13 | 0 | 0 |
| nrea-cli `archive_contract` | 1 | 0 | 0 |
| nrea-cli `assets` | 14 | 0 | 0 |
| nrea-cli `baseline` | 4 | 0 | 0 |
| nrea-cli `completeness` | 11 | 0 | 0 |
| nrea-cli `completions` | 5 | 0 | 0 |
| nrea-cli `config` | 12 | 0 | 0 |
| nrea-cli `dotnet_verifier` | 0 | 0 | 0 |
| nrea-cli `first_run` | 1 | 0 | 0 |
| nrea-cli `fuzz_like` | 6 | 0 | 0 |
| nrea-cli `go_verifier` | 0 | 0 | 0 |
| nrea-cli `godot_audit` | 6 | 0 | 0 |
| nrea-cli `harden` | 3 | 0 | 0 |
| nrea-cli `harden_security` | 8 | 0 | 0 |
| nrea-cli `inline_source_map` | 1 | 0 | 0 |
| nrea-cli `integration` | 16 | 0 | 0 |
| nrea-cli `jar_security` | 4 | 0 | 0 |
| nrea-cli `java_audit` | 2 | 0 | 0 |
| nrea-cli `managed_envelopes` | 0 | 0 | 0 |
| nrea-cli `native_audit` | 14 | 0 | 0 |
| nrea-cli `plan` | 9 | 0 | 0 |
| nrea-cli `presets` | 6 | 0 | 0 |
| nrea-cli `production` | 9 | 0 | 0 |
| nrea-cli `provenance` | 8 | 0 | 0 |
| nrea-cli `report_llm` | 5 | 0 | 0 |
| nrea-cli `schemas` | 2 | 0 | 0 |
| nrea-cli `sdk_rust_replay` | 0 | 0 | 0 |
| nrea-cli `security_extra` | 17 | 0 | 0 |
| nrea-cli `vm` | 3 | 0 | 0 |
| nrea-cli `wave1a_edges` | 10 | 0 | 0 |
| nrea-core lib | 32 | 0 | 0 |
| nrea-harden lib | 3 | 0 | 0 |
| nrea-integrity lib | 7 | 0 | 0 |
| nrea-integrity `inventory` | 6 | 0 | 0 |
| nrea-integrity `publisher_rollover` | 1 | 0 | 0 |
| nrea-integrity `reproducibility` | 1 | 0 | 0 |
| nrea-integrity `signature_contract` | 2 | 0 | 0 |
| nrea-integrity `signed_parser` | 4 | 0 | 0 |
| nrea-integrity `wire_roundtrip` | 1 | 0 | 0 |
| nrea-plan lib | 22 | 0 | 0 |
| nrea-protect lib | 0 | 0 | 0 |
| nrea-report lib | 14 | 0 | 0 |
| nrea-scan lib | 131 | 0 | 0 |
| nrea-scan `elf_policy` example | 6 | 0 | 0 |
| nrea-vm lib | 18 | 0 | 0 |
| nrea-vm `resistance` | 10 | 0 | 0 |
| Doc-tests (10 crates) | 0 each | 0 | 0 |

### Release binary

```text
COMMAND: cargo build --release
START_UTC: 2026-12-20T13:47:52Z
END_UTC: 2026-12-20T13:48:08Z
EXIT: 0
```

```text
$ file ./target/release/nrea
./target/release/nrea: Mach-O 64-bit executable arm64

$ ./target/release/nrea --version
nrea 2.0.0
exit 0

$ ./target/release/nrea doctor
nrea 2.0.0 on macos/aarch64
  cargo        found cargo 1.100.1 (3acc79c0c 2026-11-05)
  rustc        found rustc 1.100.1 (20ddd0171 2026-11-25)
  dotnet       MISSING
  node         found v24.24.0
  python       found Python 3.14.8
  gitleaks     MISSING
  syft         MISSING
  osv-scanner  MISSING
  trivy        MISSING
  cosign       MISSING
exit 0
```

Local release binary SHA-256: `05efd3409665ddf06a66f483f3cdf8a91c04fc0103485020a9fdb98e46e7acdb` (7142896 bytes).

## 3. Real Mach-O / `.app` / `.dSYM` / `codesign` end-to-end

Synthetic C source only. No credentials.

```text
clang -g -O0 synthetic_game.c -o SyntheticGame.app/Contents/MacOS/SyntheticGame
exit 0
file: Mach-O 64-bit executable arm64
SHA-256: 19549862444744840233b658cca1de2f3defc97123f4ba2d4b1a6295e492a776
UUID: CE425F97-F3CC-42C4-9A99-AE4CD0E8786B (arm64)
nm: _main, _synthetic_score
```

Apple clang `-g` also emitted `SyntheticGame.app/Contents/MacOS/SyntheticGame.dSYM`.  
`dsymutil ... -o SyntheticGame.app.dSYM` exited **0** with:

```text
warning: (arm64) .../synthetic_game-5574b3.o unable to open object file: No such file or directory
warning: no debug symbols in executable (-arch arm64)
```

Both `.dSYM` UUIDs matched the executable. `dwarfdump --debug-info` on the executable printed an empty `.debug_info contents:` block; DWARF lived in the `.dSYM` bundles.

Bundle contents: `Info.plist` (`CFBundleIdentifier=dev.nrea.synthetic.game`), `Contents/MacOS/SyntheticGame`, synthetic `Contents/Resources/synthetic-config.json`, plus `config/settings.Development.json` in the release tree.

```text
codesign --force --sign - SyntheticGame.app
exit 0
Signature=adhoc
Identifier=dev.nrea.synthetic.game
CDHash=abe9d321693f417477c00f923e6aeccb6b43a5ed

codesign --verify --verbose=2 SyntheticGame.app
SyntheticGame.app: valid on disk
SyntheticGame.app: satisfies its Designated Requirement
exit 0

SyntheticGame.app/Contents/MacOS/SyntheticGame
synthetic-game 40
exit 0
```

### NREA pipeline

| Step | Exit | Observed |
| --- | ---: | --- |
| `nrea scan` before | 1 | `scanned 11 files (75198 bytes) in 'release': 9 findings (critical 0, high 1, medium 7, low 1, info 0)` |
| `nrea keygen` | 0 | wrote private/public JSON in a temp directory (not committed) |
| `nrea protect --sign-key` | 0 | `copied 4 files (55740 bytes), removed 1, archived 6, manifest written: true, signed: true` / `findings: 9 -> 1` |
| `nrea scan` after | 0 | `scanned 7 files (63301 bytes) in 'protected': 1 findings (critical 0, high 0, medium 1, low 0, info 0)` |
| `nrea verify --require-signature` | 0 | `OK (expected 4, verified 4, missing 0, modified 0, unexpected 0, signature: valid, trusted)` |
| `nrea compare` | 0 | `files 11 -> 4, bytes 75198 -> 55740 (delta -19458), findings 9 -> 1 (resolved 7, remaining 1)` |
| tamper: flip Mach-O byte 0 `207 -> 206` then `nrea verify --require-signature` | 1 | `FAILED (expected 4, verified 3, missing 0, modified 1, unexpected 0, signature: valid, trusted)` |

Before findings:

- high `NREA-CFG-001` `config/settings.Development.json`
- medium `NREA-DBG-001` on six `.dSYM` files (`SyntheticGame.app.dSYM/...` and nested `Contents/MacOS/SyntheticGame.dSYM/...`)
- medium `NREA-NATIVE-005` `SyntheticGame.app/Contents/MacOS/SyntheticGame`
- low `NREA-INT-001` `.`

After findings:

- medium `NREA-NATIVE-005` `SyntheticGame.app/Contents/MacOS/SyntheticGame`

`.dSYM` handling: protect archived all six debug-symbol files. The remaining `NREA-NATIVE-005` is the Mach-O symbol table; this protect run did not strip it.

Tamper detail:

```text
[modified] SyntheticGame.app/Contents/MacOS/SyntheticGame: expected sha256 19549862444744840233b658cca1de2f3defc97123f4ba2d4b1a6295e492a776 (51840 bytes), found 3ab301b1278845320fc7bd5159acb082ec45e10d956e7ec2d2ec1bd8baba4373 (51840 bytes)
```

Apple `codesign --verify` after protect exited **1**:

```text
file missing: .../protected/SyntheticGame.app/Contents/MacOS/SyntheticGame.dSYM/Contents/Resources/DWARF/SyntheticGame
file missing: .../protected/SyntheticGame.app/Contents/MacOS/SyntheticGame.dSYM/Contents/Resources/Relocations/aarch64/SyntheticGame.yml
file missing: .../protected/SyntheticGame.app/Contents/MacOS/SyntheticGame.dSYM/Contents/Info.plist
protected/SyntheticGame.app: a sealed resource is missing or invalid
```

The staged Mach-O still printed `synthetic-game 40` (exit 0). NREA archived the nested `.dSYM` that Apple codesign had sealed. NREA does not re-sign or verify Apple code signatures. NREA `verify --require-signature` is a separate Ed25519 manifest check and passed before tamper.

## 4. Native macOS anti-debug / runtime and installer smoke

NREA exposes a macOS debugger probe (`proc_pidinfo` / `PROC_FLAG_TRACED`) and `nrea vm run --strict-runtime`. It does not expose an anti-VM guest-detection CLI. This host reported `kern.hv_vmm_present = 1` and CPU brand `Apple M4 Pro (Virtual)`.

| Command | Exit | Result |
| --- | ---: | --- |
| `cargo test -p nrea-vm --test resistance --locked -- --nocapture` | 0 | 10 passed; 0 failed; 0 ignored (`debugger_guard_is_queryable`, `strict_runtime_fails_closed_when_debugger_is_present`, `single_byte_tamper_fails_closed`, ...) |
| `cargo test -p nrea-vm debugger_guard --locked -- --nocapture` | 0 | 1 passed (`debugger_guard_is_queryable`) |
| `cargo test -p nrea-vm strict_runtime --locked -- --nocapture` | 0 | 1 passed (`strict_runtime_fails_closed_when_debugger_is_present`) |
| `cargo test -p nrea-cli --test native_audit --locked macos -- --nocapture` | 0 | 1 passed (`macos_clang_objects_and_extensionless_application_survive_staging`) |
| `cargo test -p nrea-cli --test native_audit --locked extensionless -- --nocapture` | 0 | 2 passed |
| `cargo test -p nrea-cli --test vm --locked -- --nocapture` | 0 | 3 passed, including `protect_vm_hardens_pe_and_macho_and_detects_tamper` |
| `nrea vm run ... --func check_license --arg 424242` | 0 | `1` |
| same with `--strict-runtime`, no debugger | 0 | `1` |
| `lldb -b -o run -- nrea vm run ... --strict-runtime` | process exit 2 | `nrea: error: runtime integrity check failed: debugger attached` |
| `lldb` launch without `--strict-runtime` | process exit 0 | `1` |

### Demo and quickstart

```text
$ bash scripts/demo_60s.sh ./target/release/nrea
BEFORE  scanned 11 files (1351 bytes) in 'sample-game': 8 findings (critical 0, high 4, medium 2, low 2, info 0)
AFTER   findings: 8 -> 0
RUN     check_license(424242) = 1
VERIFY  OK (expected 6, verified 6, missing 0, modified 0, unexpected 0, signature: valid, trusted)
TAMPER  tamper detected (exit 1)
elapsed: 0s
DEMO_60S: PASS
exit 0

$ bash scripts/quickstart.sh ./target/release/nrea
findings: 8  complete: True
check_license(424242) = 1
tamper detected (exit 1)
QUICKSTART: PASS
exit 0
```

### Live `install.sh` of published `v2.0.0`

```text
$ bash install.sh --version v2.0.0 --install-dir <temp>
Detected platform: macos/aarch64
Downloading NREA v2.0.0 for macos/aarch64 (nrea-macos-aarch64) from GitHub releases...
SHA-256 checksum verified: 070aac7207569422af2490abc7fd87f5b5d79ddf2314c6b51925bd418acccb25
Installed: <temp>/nrea
Verified staged binary: nrea 2.0.0
Authenticity: not verified (no signed metadata / trust root supplied).
exit 0

$ <temp>/nrea --version
nrea 2.0.0
exit 0
```

Installed file: Mach-O 64-bit executable arm64, 7051568 bytes. SHA-256 matches the GitHub release digest `sha256:070aac7207569422af2490abc7fd87f5b5d79ddf2314c6b51925bd418acccb25`.

## Limitations

- One virtual Mac, macOS 26.6.2 arm64. Physical hardware and Intel `nrea-macos-x86_64` runtime were not measured.
- Default `TMPDIR` `cargo test --workspace` failed on `/var` symlink ancestors; canonical `TMPDIR` passed 476/476.
- Nested `.dSYM` removal after protect invalidated the Apple ad-hoc bundle seal. NREA integrity verification is independent of Apple codesign.
- `NREA-NATIVE-005` remained after protect on this Mach-O.
- Synthetic first-party fixtures only.
