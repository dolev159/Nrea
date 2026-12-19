<div align="center">

<img src="docs/assets/nrea-banner.webp" alt="NREA — Anti-Reverse Engineering: mechanical scorpion emblem on a dark circuit-board background" width="100%" />

<img src="docs/assets/nrea-orange-rule.svg" alt="" width="100%" height="6" />

<br />

<img src="docs/assets/nrea-emblem.webp" alt="NREA scorpion emblem" width="138" />

# NREA

<img src="docs/assets/nrea-tagline.svg" alt="Open-source Anti-Reverse-Engineering and AI-Reconstruction Resistance" width="820" />

**Open-source Anti-Reverse-Engineering & AI-Reconstruction Resistance for Games, Apps, and Software.**

Local-first. MIT. One Rust CLI. Scan what you ship, harden it, virtualize critical logic, sign the result, and prove tampering.

[![CI](https://github.com/dolev159/Nrea/actions/workflows/ci.yml/badge.svg)](https://github.com/dolev159/Nrea/actions/workflows/ci.yml)
[![Secret scan](https://github.com/dolev159/Nrea/actions/workflows/secret-scan.yml/badge.svg)](https://github.com/dolev159/Nrea/actions/workflows/secret-scan.yml)
[![Release](https://img.shields.io/github/v/release/dolev159/Nrea?display_name=tag&label=release&color=f97316)](https://github.com/dolev159/Nrea/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-f97316.svg)](LICENSE)
[![Built with Rust](https://img.shields.io/badge/built_with-Rust-f97316?logo=rust)](Cargo.toml)

**[Install](#install)** · **[60-second demo](#60-second-demo)** · **[Defense stack](#layered-defense-stack)** · **[NREA vs BLA](#nrea-vs-bla)** · **[Docs](#documentation)**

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

The published `v1.1.0` assets are x86-64 Windows, Linux, and macOS. This checkout is `1.2.0` and also builds `nrea-linux-aarch64` and `nrea-macos-aarch64`; those assets ship with the next tagged release. Until then, Apple Silicon and Linux aarch64 users should install from source. Details: [installation](docs/installation.md).

## 60-second demo

No Node. No PowerShell-only pipeline. From a clone, after `cargo build --release -p nrea-cli`:

```bash
bash scripts/quickstart.sh ./target/release/nrea
```

Windows: `powershell -ExecutionPolicy Bypass -File scripts/quickstart.ps1`.

MEASURED on this Linux checkout, 2026-12-19, `nrea 1.2.0`:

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

The sample game ships exposures plus license, rules, and score logic. `protect --vm` virtualizes those modules, `verify` accepts the signed copy, and a one-byte change fails closed.

## Layered defense stack

| Layer | What it does | Honest scope |
|---|---|---|
| 1. Exposure stripping | `nrea scan` / `nrea protect` find and stage away shipped sources, maps, symbols, env files, keys, and internal docs | Heuristic scanner. Incomplete scans can fail closed with `--fail-on-incomplete` |
| 2. Code hardening | `nrea harden` wraps Terser, javascript-obfuscator, and Obfuscar in a staged copy | Obfuscation did **not** stop reconstruction of small synthetic fixtures in our own measurements |
| 3. Custom bytecode VM | `nrea protect --vm` compiles `.nrea`, `// nrea-vm` JS, and a documented WASM i32/i64 subset into AES-256-GCM modules with per-build opcode maps, encrypted pools, opaque predicates, a flattened dispatcher, i64 arithmetic/bitwise ops, scratch memory, and multi-function calls | Selected logic only. Native engines, full JavaScript, and arbitrary WASM stay out of scope |
| 4. Native strip + seal | `nrea protect --vm` strips ELF/PE/Mach-O debug metadata where safe and writes an Ed25519-signed integrity manifest | Binary stripping and signed sealing. This is not native x86_64/ARM64 lifting |
| 5. Ed25519 integrity | Signed manifests, signed VM modules, runtime self-checksums, and fail-closed verify | Detects tampering. A determined analyst with the runtime can still study the interpreter |

Runtime guards in `nrea-vm` check Ed25519 signatures, AES-GCM authentication, module self-checksums, and debugger presence on Linux (`TracerPid`), macOS (`proc_pidinfo` / `PROC_FLAG_TRACED`), and Windows (`IsDebuggerPresent`) when `--strict-runtime` is set. These checks raise casual-analysis cost. They are not anti-cheat, not anti-VM, and not a kernel component.

## NREA vs BLA

Both tools on the same 29-file labelled release tree (19 exposures, 9 clean decoys). MEASURED, local, no LLM.

| | NREA | BLA 3.10.14 CLI | BLA CLI + library check |
|---|---|---|---|
| Exposures found | **19/19** | 10/19 | 13/19 |
| False positives (of 9 decoys) | **0** | 0 | 0 |
| Recall / precision | **100% / 100%** | 52.6% / 100% | 68.4% / 100% |

<p align="center"><img src="docs/assets/nrea-vs-bla-detection.png" alt="NREA vs BLA release-exposure detection table showing NREA 19/19 with 0 false positives" width="820"></p>

BLA missed a `.map` without `sourcesContent`, an ELF `.debug` file, `config/late.env`, a cloud key in shipped JS, and Electron `remote-debugging-port`. The earlier NREA false positive was `.env.example`; env templates are now hard negatives. We wrote this corpus and fixed NREA against it, so this is not independent accuracy. Method: [NREA vs BLA](docs/nrea-vs-bla.md). Compact result: [`benchmarks/results/nrea-vs-bla.json`](benchmarks/results/nrea-vs-bla.json).

### Public open-source corpus

`scripts/compare_public_corpus.py` downloads pinned public trees and counts findings. MEASURED 2026-12-19:

| Corpus | Kind | NREA findings | BLA `inspect-release` |
|---|---|---|---|
| `mdn-webassembly-examples` | WASM | 5 | 0 |
| `electron-minimal-repro` | Electron | 2 | 0 |
| `phaser-3.80.1` | JS game engine | 2085 | 16 |
| `godot-demo-projects` | Godot | 50 | 0 |

These counts are not labelled precision/recall. They show what BLA's release inspector does not report on real public trees: WASM metadata, Electron sources, Phaser sources, and Godot scripts. Reproduce with `python scripts/compare_public_corpus.py`. Summary: [`benchmarks/results/public-corpus.md`](benchmarks/results/public-corpus.md).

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

Workspace crates: `nrea-core`, `nrea-scan`, `nrea-plan`, `nrea-protect`, `nrea-harden`, `nrea-vm`, `nrea-assets`, `nrea-integrity`, `nrea-report`, `nrea-benchmark`, `nrea-cli`. Details: [architecture](docs/architecture.md), [VM](docs/vm.md).

## Measure reconstruction honestly

| Command | What it actually does |
|---|---|
| `nrea ai scan` | Deterministic exposure oracle. Classifies leftover maps, symbols, strings, and task markers. **No LLM.** |
| `scripts/run-ai-benchmark.py` | Optional before/after LLM reconstruction harness for standard-hardened and VM-virtualized builds, across models. Requires `--confirm-spend`. `--dry-run` writes a NOT MEASURED artifact and spends nothing. |

Our recorded LLM runs showed that minification and obfuscation did not stop reconstruction of small synthetic functions. We publish that.

VM static-analysis resistance is **MEASURED** in [`benchmarks/vm-resistance.md`](benchmarks/vm-resistance.md):

| Metric | Result |
|---|---|
| Independent builds | 100 |
| Unique opcode maps | 100 / 100 |
| Fixed-opcode predictability | 0.00% |
| Encrypted payload Shannon entropy | min 7.9983 / mean 7.9986 / max 7.9989 bits/byte |
| Plaintext constant/string leakage hits | 0 |
| 1-byte mutation rejection | 100% (4/4 regions) |

A 100% blind reverse-engineering evaluation of [`benchmarks/llm-re-benchmark/attacker_packet/`](benchmarks/llm-re-benchmark/attacker_packet/) is **MEASURED** in [`benchmarks/llm-re-resistance.md`](benchmarks/llm-re-resistance.md). The evaluator did not read `ground_truth.json`, and `tier2_nrea_vm` was scored first in a zero-context pass. This measures static artifact analysis on five synthetic targets. Runtime or dynamic memory extraction, when the host holds the decryption key, is a separate threat model.

| Tier | Magic % | Passing input % | Predicate % | Score % |
|---|---:|---:|---:|---:|
| tier0_plaintext | 100.00 | 100.00 | 0.00 | 70.00 |
| tier1_obfuscated | 100.00 | 100.00 | 0.00 | 70.00 |
| tier2_nrea_vm | 0.00 | 0.00 | 0.00 | 0.00 |

On this run, `tier2_nrea_vm` yielded **0%** static recovery. `tier0_plaintext` and `tier1_obfuscated` recovered every ground-truth magic constant and a functionally valid passing input. Predicate scores stayed 0% because the scorer requires exact ground-truth wording, and the submission used paraphrases. Overall exact-recovery score: **46.67%**.

## Results that are actually measured

| Area | Result | Source |
|---|---|---|
| Detection, synthetic corpus | 135 files: **TP 53 / FP 0 / FN 0** | [`detection-metrics-synthetic.md`](benchmarks/results/detection-metrics-synthetic.md) |
| BLA labelled corpus | **19/19**, FP **0** | [`nrea-vs-bla.json`](benchmarks/results/nrea-vs-bla.json) |
| Sample-game quickstart | scan 7 findings → `protect --vm` 3 modules → verify OK → 1-byte tamper FAIL | `scripts/quickstart.sh` |
| VM static-analysis resistance | 100/100 unique opcode maps, 0.00% fixed-opcode predictability, Shannon entropy min 7.9983 / mean 7.9986 / max 7.9989 bits/byte, 0 plaintext leak hits, 100% 1-byte tamper rejection | [`benchmarks/vm-resistance.md`](benchmarks/vm-resistance.md) |
| Blind LLM RE evaluation | MEASURED static recovery: tier0 **70.00%**, tier1 **70.00%**, tier2 **0.00%**; overall **46.67%** | [`benchmarks/llm-re-resistance.md`](benchmarks/llm-re-resistance.md) |
| Docker image | `docker build -t nrea-cli .` and `docker run --rm nrea-cli --version` → `nrea 1.1.0` | [CI integration](docs/ci-integration.md) |

**NOT MEASURED:** independent real-world precision/recall, human analysts, cross-model VM reconstruction, runtime/dynamic extraction from a live host, an independent security audit.

## What NREA does not do

- It does not guarantee that a shipped client cannot be reversed.
- It does not virtualize arbitrary native binaries, full JavaScript, or general WASM. Native ELF/PE/Mach-O files can be stripped and sealed; they are not lifted into the VM.
- It does not hide secrets on an untrusted client.
- It includes no malware concealment, EDR evasion, anti-VM, analyzer disruption, hidden prompt injection, DRM bypass, or kernel components.
- It is not independently audited.

More: [threat model](docs/threat-model.md), [VM limits](docs/vm.md), [security policy](SECURITY.md).

## Testing

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python tools/secret_scan.py --all
python scripts/validate-schemas.py
bash scripts/quickstart.sh ./target/release/nrea
```

The optional LLM harness requires `--confirm-spend`. See [testing](docs/testing.md).

## Documentation

- **Start:** [first run](docs/first-run.md) · [install](docs/installation.md) · [CLI](docs/cli-reference.md) · [VM](docs/vm.md)
- **Evidence:** [NREA vs BLA](docs/nrea-vs-bla.md) · [public corpus](benchmarks/results/public-corpus.md) · [VM resistance](benchmarks/vm-resistance.md) · [blind LLM RE](benchmarks/llm-re-resistance.md) · [benchmarks](docs/benchmark-results.md)
- **Project:** [changelog](CHANGELOG.md) · [contributing](CONTRIBUTING.md) · [docs index](docs/index.md) · [archive](docs/archive/README.md)

## License

MIT — see [LICENSE](LICENSE). Third-party components: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

<div align="center">

**NREA — Protect. Verify. Prove.**

[Report an issue](https://github.com/dolev159/Nrea/issues/new/choose) · [Latest release](https://github.com/dolev159/Nrea/releases/latest) · [VM docs](docs/vm.md)

</div>
