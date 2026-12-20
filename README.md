<div align="center">

<img src="docs/assets/nrea-banner.webp" alt="NREA — Anti-Reverse Engineering: mechanical scorpion emblem on a dark circuit-board background" width="100%" />

<img src="docs/assets/nrea-orange-rule.svg" alt="" width="100%" height="6" />

<br />

<img src="docs/assets/nrea-emblem.webp" alt="NREA scorpion emblem" width="138" />

# NREA

<img src="docs/assets/nrea-tagline.svg" alt="Open-source Anti-Reverse-Engineering and AI-Reconstruction Resistance" width="820" />

**Open-source Anti-Reverse-Engineering & AI-Reconstruction Resistance for Games, Apps, and Software.**

Local-first. MIT. One Rust CLI. Scan what you ship, harden it, virtualize critical logic, sign the result, and prove tampering.

[![CI](https://github.com/dolev159/Nrea/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/dolev159/Nrea/actions/workflows/ci.yml)
[![Secret scan](https://github.com/dolev159/Nrea/actions/workflows/secret-scan.yml/badge.svg?branch=main)](https://github.com/dolev159/Nrea/actions/workflows/secret-scan.yml)
[![Release](https://img.shields.io/github/v/release/dolev159/Nrea?display_name=tag&label=release&color=f97316)](https://github.com/dolev159/Nrea/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-f97316.svg)](LICENSE)
[![Built with Rust](https://img.shields.io/badge/built_with-Rust-f97316?logo=rust)](Cargo.toml)

**[Install](#install)** · **[60-second demo](#60-second-demo)** · **[Defense stack](#layered-defense-stack)** · **[Measured results](#results-that-are-actually-measured)** · **[Docs](#documentation)**

</div>

> [!IMPORTANT]
> NREA raises the cost of reverse engineering and reconstruction. It does not make client-side code impossible to analyse. Keep secrets, licensing authority, and game-economy rules on a server you control. `nrea ai scan` is a **deterministic exposure oracle**. It does not run an LLM.

## Install

```bash
cargo install --git https://github.com/dolev159/Nrea --locked nrea-cli
```

From a clone:

```bash
cargo install --path crates/nrea-cli --locked
```

Verified release binaries (SHA-256 checked before install):

```bash
curl -fsSL https://raw.githubusercontent.com/dolev159/Nrea/main/install.sh | sh
```

Windows:

```powershell
irm https://raw.githubusercontent.com/dolev159/Nrea/main/install.ps1 | iex
```

The latest release, [`v1.3.0`](https://github.com/dolev159/Nrea/releases/tag/v1.3.0), publishes Windows x86_64, Linux x86_64 and aarch64, and macOS x86_64 and Apple Silicon binaries, each with a `.sha256` file. The one-line installers default to `v1.3.0`. The workspace version in `Cargo.toml` was not bumped for this release, so `nrea --version` prints `nrea 1.2.0` for binaries built from the `v1.3.0` tag. Details: [installation](docs/installation.md).

## 60-second demo

No Node. No PowerShell-only pipeline. From a clone, after `cargo build --release -p nrea-cli`:

```bash
bash scripts/demo_60s.sh ./target/release/nrea
bash scripts/quickstart.sh ./target/release/nrea
```

Windows: `powershell -ExecutionPolicy Bypass -File scripts/quickstart.ps1`.

MEASURED on this Linux checkout, 2026-12-20, with the CLI built from this repository (`nrea --version` prints `nrea 1.2.0`):

```text
$ nrea scan fixtures/sample-game
scanned 11 files (1351 bytes) in 'sample-game': 7 findings (critical 0, high 3, medium 2, low 2, info 0)

$ nrea protect fixtures/sample-game --output protected --vm --sign-key private.json
virtualized 3 logic file(s) into signed bytecode modules
  logic/license.nrea -> logic/license.nrea.nreavm
  logic/rules.js -> logic/rules.js.nreavm
  logic/score.wasm -> logic/score.wasm.nreavm
native hardening: stripped debug/symbol metadata where safe and wrote a signed integrity manifest (not native lifting)
protected 'sample-game' -> 'protected': copied 6 files (852 bytes), removed 3, archived 2, manifest written: true, signed: true
findings: 7 -> 0

$ nrea vm run protected/logic/license.nrea.nreavm --func check_license --arg 424242 --public-key public.json
check_license(424242) = 1

$ nrea verify protected --public-key public.json --require-signature
verify 'protected': OK (expected 6, verified 6, missing 0, modified 0, unexpected 0, signature: valid, trusted)
native integrity: OK (0 artifact(s); stripping + signed seal, not native lifting)

$ nrea verify protected --public-key public.json --require-signature
verify 'protected': FAILED (expected 6, verified 5, missing 0, modified 1, unexpected 0, signature: valid, trusted)
  [modified] game.dat
```

The sample game ships exposures plus license, rules, and score logic. `protect --vm` virtualizes those modules, `verify` accepts the signed copy, and a one-byte change fails closed. Judge walkthrough: [competition demo](docs/COMPETITION-DEMO.md).

## Layered defense stack

| Layer | What it does | Honest scope |
|---|---|---|
| 1. Exposure stripping | `nrea scan` / `nrea protect` find and stage away shipped sources, maps, symbols, env files, keys, and internal docs | Heuristic scanner. Incomplete scans can fail closed with `--fail-on-incomplete` |
| 2. Code hardening | `nrea harden` wraps Terser, javascript-obfuscator, and Obfuscar in a staged copy | Obfuscation did **not** stop reconstruction of small synthetic fixtures in our own measurements |
| 3. Custom bytecode VM | `nrea protect --vm` compiles `.nrea`, `// nrea-vm` JS, and a documented WASM i32/i64 subset into AES-256-GCM modules with per-build opcode maps, encrypted pools, opaque predicates, a flattened dispatcher, i64 arithmetic/bitwise ops, scratch memory, and multi-function calls | Selected logic only. Native engines, full JavaScript, and arbitrary WASM stay out of scope |
| 4. Native strip + seal | `nrea protect --vm` strips ELF/PE/Mach-O debug metadata where safe and writes an Ed25519-signed integrity manifest | Binary stripping and signed sealing. This is not native x86_64/ARM64 lifting |
| 5. Ed25519 integrity | Signed manifests, signed VM modules, runtime self-checksums, and fail-closed verify | Detects tampering. A determined analyst with the runtime can still study the interpreter |

Runtime guards in `nrea-vm` check Ed25519 signatures, AES-GCM authentication, module self-checksums, and debugger presence on Linux (`TracerPid`), macOS (`proc_pidinfo` / `PROC_FLAG_TRACED`), and Windows (`IsDebuggerPresent`) when `--strict-runtime` is set. These checks raise casual-analysis cost. They are not anti-cheat, not anti-VM, and not a kernel component.

## Results that are actually measured

Workspace gates on merged `main`: **444** tests, `cargo fmt`, Clippy `-D warnings`, and `cargo audit --deny warnings` clean.

| Area | Result | Source |
|---|---|---|
| 100-program functional equivalence | Static extractor: plaintext **100/100**, hex-obfuscated **100/100**, sealed VM **0/100**. Runtime oracle of sealed modules: **100/100** | [`llm-re-resistance.md`](benchmarks/llm-re-resistance.md) |
| Fair BLA 3.10.15 comparison | Labeled F1 **1.00** vs **0.857** on all labeled categories | [`COMPETITOR-COMPARISON.md`](docs/COMPETITOR-COMPARISON.md) |
| Detection, synthetic corpus | 135 files: **TP 53 / FP 0 / FN 0** | [`detection-metrics-synthetic.md`](benchmarks/results/detection-metrics-synthetic.md) |
| Sample-game demo | scan 7 findings → `protect --vm` 3 modules → verify OK → 1-byte tamper FAIL | `scripts/demo_60s.sh` |
| Game and app examples | 12 synthetic samples, `bash examples/validate-all.sh` PASS | [`examples/`](examples/README.md) |
| Performance | Startup 0.001260 s; small/medium/large scan 0.0035 / 0.0097 / 0.0860 s; VM correctness PASS | [`benchmarks/performance/RESULTS.md`](benchmarks/performance/RESULTS.md) |
| Reports and inventory | SARIF 2.1.0, HTML, file SBOM, deterministic workspace SBOM (136 components) | [`QUALITY-GATES.md`](docs/QUALITY-GATES.md) |
| VM static-analysis resistance | 100/100 unique opcode maps, 0.00% fixed-opcode predictability, 0 plaintext leak hits | [`benchmarks/vm-resistance.md`](benchmarks/vm-resistance.md) |

<p align="center"><img src="docs/charts/llm-re-resistance-tiers.png" alt="100-program static logic equivalence: 100 percent plaintext, 100 percent obfuscated, 0 percent sealed VM" width="820"></p>

<p align="center"><img src="docs/charts/nrea-vs-bla-f1.png" alt="Labeled detection F1: NREA 1.00 versus BLA 3.10.15 0.857 on all labeled categories" width="820"></p>

The 100-program suite is synthetic. The static extractor is not a live LLM. A frontier-model run on the held-out split is **NOT MEASURED**. The labeled BLA corpus was written by the NREA authors. Charts are generated from committed measurements in [`docs/charts/`](docs/charts/README.md).

The historical five-target 70% / 70% / 0% scores were a wording-match artifact. Current headline scoring executes recovered logic against oracle vectors. Method: [benchmark methodology](docs/BENCHMARK-METHODOLOGY.md).

**NOT MEASURED:** independent real-world precision/recall, human analysts, a live frontier LLM on the 100-program held-out set, runtime extraction from a live host, an independent third-party security audit.

## NREA vs BLA

Fair labeled comparison, BLA 3.10.15, identical 14-file inputs. MEASURED, local, no LLM.

| Tool / scope | Precision | Recall | F1 |
|---|---:|---:|---:|
| NREA, all labeled categories | 1.00 | 1.00 | **1.00** |
| BLA inspect-release + lint, all labeled categories | 1.00 | 0.75 | **0.857** |

BLA missed the shipped `src/game.js` file and `config/dev.json`. Intersection categories that both tools can reasonably detect scored F1 1.00 for both tools. Full method: [competitor comparison](docs/COMPETITOR-COMPARISON.md).

The earlier 29-file 19/19 corpus remains in [`docs/nrea-vs-bla.md`](docs/nrea-vs-bla.md). That corpus is also author-written.

### Public open-source corpus

Finding counts, not labelled precision/recall. MEASURED:

| Corpus | Kind | NREA findings | BLA `inspect-release` |
|---|---|---|---|
| `mdn-webassembly-examples` | WASM | 5, incomplete | 0 |
| `electron-minimal-repro` | Electron | 2 | 0 |
| `phaser-3.80.1` | JS game engine | 2085, complete with raised read limit | 16, partial |
| `godot-demo-projects` | Godot | 50 | 0 |

MDN stays incomplete because one module is WebAssembly version 13, not core v1. Summary: [`docs/COMPETITOR-COMPARISON.md`](docs/COMPETITOR-COMPARISON.md).

## Architecture

```text
                 nrea-cli
        scan / protect / vm / verify / ai
                     |
     +---------------+----------------+
     |               |                |
 nrea-scan     nrea-protect       nrea-vm
 exposure      staged copy     bytecode VM
     |          + harden            |
     |               |         AES-GCM + Ed25519
     +-------+-------+----------------+
             |
      nrea-integrity
      SHA-256 manifest
      Ed25519 sign/verify
```

Workspace crates: `nrea-core`, `nrea-scan`, `nrea-plan`, `nrea-protect`, `nrea-harden`, `nrea-vm`, `nrea-assets`, `nrea-integrity`, `nrea-report`, `nrea-benchmark`, `nrea-cli`. Details: [architecture](docs/ARCHITECTURE.md), [VM](docs/vm.md).

## What NREA does not do

- It does not guarantee that a shipped client cannot be reversed.
- It does not virtualize arbitrary native binaries, full JavaScript, or general WASM. Native ELF/PE/Mach-O files can be stripped and sealed; they are not lifted into the VM.
- It does not hide secrets on an untrusted client.
- It includes no malware concealment, EDR evasion, anti-VM, analyzer disruption, hidden prompt injection, DRM bypass, or kernel components.
- It is not independently audited.

More: [threat model](docs/THREAT-MODEL.md), [limitations](docs/LIMITATIONS.md), [VM limits](docs/vm.md), [security policy](SECURITY.md).

## Testing

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo audit --deny warnings
python3 tools/secret_scan.py --worktree
python3 tools/secret_scan.py --rev HEAD
python3 scripts/validate-schemas.py
bash scripts/demo_60s.sh ./target/release/nrea
bash examples/validate-all.sh
```

`python3 tools/secret_scan.py --all` still reports a historical demo-license assignment on a closed remote branch. CI scans the working tree, `HEAD`, and `origin/main..HEAD`. See [testing](docs/testing.md) and [independent validation](docs/INDEPENDENT-VALIDATION.md).

## Documentation

- **Start:** [first run](docs/first-run.md) · [install](docs/installation.md) · [CLI](docs/cli-reference.md) · [VM](docs/vm.md) · [examples](examples/README.md)
- **Buildathon:** [competition demo](docs/COMPETITION-DEMO.md) · [engineering status](docs/ENGINEERING-STATUS.md) · [quality gates](docs/QUALITY-GATES.md) · [benchmark methodology](docs/BENCHMARK-METHODOLOGY.md) · [competitor comparison](docs/COMPETITOR-COMPARISON.md) · [production readiness](docs/PRODUCTION-READINESS.md) · [independent validation](docs/INDEPENDENT-VALIDATION.md)
- **Assurance:** [architecture](docs/ARCHITECTURE.md) · [threat model](docs/THREAT-MODEL.md) · [limitations](docs/LIMITATIONS.md) · [platforms](docs/PLATFORMS.md) · [charts](docs/charts/README.md)
- **Evidence:** [100-program suite](benchmarks/llm-re-resistance.md) · [performance](benchmarks/performance/RESULTS.md) · [VM resistance](benchmarks/vm-resistance.md)
- **Project:** [changelog](CHANGELOG.md) · [contributing](CONTRIBUTING.md) · [docs index](docs/index.md) · [archive](docs/archive/README.md)

## License

MIT — see [LICENSE](LICENSE). Third-party components: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

<div align="center">

**NREA — Protect. Verify. Prove.**

[Report an issue](https://github.com/dolev159/Nrea/issues/new/choose) · [Latest release](https://github.com/dolev159/Nrea/releases/latest) · [VM docs](docs/vm.md)

</div>
