<div align="center">

<img src="docs/assets/nrea-banner.webp" alt="NREA — Anti-Reverse Engineering: mechanical scorpion emblem on a dark circuit-board background" width="100%" />

<img src="docs/assets/nrea-orange-rule.svg" alt="" width="100%" height="6" />

<br />

<img src="docs/assets/nrea-emblem.webp" alt="NREA scorpion emblem" width="138" />

# NREA

**Open-source Anti-Reverse-Engineering & AI-Reconstruction Resistance for Games, Apps, and Software**

Protect what you ship. Verify what you protect. Prove what remains.

[![CI](https://github.com/dolev159/Nrea/actions/workflows/ci.yml/badge.svg)](https://github.com/dolev159/Nrea/actions/workflows/ci.yml)
[![Secret scan](https://github.com/dolev159/Nrea/actions/workflows/secret-scan.yml/badge.svg)](https://github.com/dolev159/Nrea/actions/workflows/secret-scan.yml)
[![Release](https://img.shields.io/github/v/release/dolev159/Nrea?display_name=tag&label=release&color=f97316)](https://github.com/dolev159/Nrea/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-f97316.svg)](LICENSE)
[![Built with Rust](https://img.shields.io/badge/built_with-Rust-f97316?logo=rust)](Cargo.toml)

</div>

NREA is a local-first Rust toolkit. It audits the artifact you actually ship, stages a cleaner copy, virtualizes critical logic into a custom bytecode VM, and verifies Ed25519-signed integrity. Client-side code can still be analysed. Secrets, licensing authority, and game-economy rules belong on a server.

## Layered defense

| Layer | What it does | Command |
|---|---|---|
| 1. Exposure stripping | Finds source maps, debug metadata, shipped sources, configs, and secret patterns in the release tree | `nrea scan` |
| 2. Code hardening | Stages a separate copy and applies established JS/.NET hardening adapters | `nrea protect`, `nrea harden` |
| 3. Custom bytecode VM | Compiles `.nrea` / `.nreasm` logic to per-build randomized opcodes, AES-GCM payloads, and encrypted constant pools | `nrea protect --vm`, `nrea vm` |
| 4. Signed integrity | Writes a SHA-256 manifest, optional Ed25519 signature, and fails closed on tamper | `nrea verify` |

`nrea ai scan` is a **deterministic exposure oracle**. It does not run an LLM. Real model reconstruction runs use `scripts/run-ai-reconstruction.py`.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/dolev159/Nrea/main/install.sh | sh
```

Windows:

```powershell
irm https://raw.githubusercontent.com/dolev159/Nrea/main/install.ps1 | iex
```

From source:

```bash
cargo install --path crates/nrea-cli
cargo install --git https://github.com/dolev159/Nrea nrea-cli
```

The installers download the matching release binary and verify its `.sha256` checksum. Linux and macOS builds cover x86_64 and aarch64; Windows covers x86_64. Details: [installation](docs/installation.md).

## 60-second CLI demo

```bash
cargo build --release -p nrea-cli
bash scripts/quickstart.sh
```

Windows:

```powershell
cargo build --release -p nrea-cli
powershell -ExecutionPolicy Bypass -File scripts/quickstart.ps1
```

The demo runs `scan -> protect --vm -> verify -> tamper FAIL` on the bundled [`fixtures/quickstart`](fixtures/quickstart) sample. Linux and macOS use `scripts/quickstart.sh`; Windows uses `scripts/quickstart.ps1`. Both call the `nrea` binary directly.

## Head-to-head: NREA vs BLA

### Labelled synthetic corpus (MEASURED, 2026-12-19)

Same 29-file tree, BLA 3.10.14. After the `.env.example` false-positive fix:

| | NREA | BLA CLI | BLA CLI + library posture |
|---|---|---|---|
| Exposures found | **19/19** | 10/19 | 13/19 |
| False positives | **0** | 0 | 0 |

Reproduce: `python scripts/compare_bla.py`. Method: [NREA vs BLA](docs/nrea-vs-bla.md).

### Public builds (MEASURED, 2026-12-19)

`python scripts/compare_bla_public.py` downloads pinned public artifacts and scans the same trees. `NREA-INT-001` (missing NREA manifest) is excluded. BLA walk-truncation warnings are excluded.

| Artifact | Kind | NREA findings | BLA findings | NREA-only |
|---|---|---|---|---|
| [sharkdp/bat v0.27.0](https://github.com/sharkdp/bat/releases/tag/v0.27.0) linux tarball | native | 0 | 0 | 0 |
| [Motrix 2.7.1](https://github.com/agalwood/Motrix/releases/tag/v2.7.1) linux deb | Electron | 7 | 0 | 7 |
| [Godot dodge-the-creeps 4.7](https://github.com/godotengine/godot-demo-projects) PCK, text scripts | Godot | 4 | 0 | 4 |
| [UnderworldRevisited 0.32.0](https://github.com/PQMarine/UnderworldRevisited/releases/tag/v0.32.0) linux player | Unity | 141 | 0 | 141 |
| [rust-wasm-game-of-life](https://github.com/bokuweb/rust-wasm-game-of-life) web subset | WASM | 0 | 1 | 0 |

Findings BLA missed and NREA caught:

- Godot: `hud.gd`, `main.gd`, `mob.gd`, `player.gd` inside `dodge.pck` (`NREA-PCK-001`)
- Electron: debug sections, unstripped symbols, and embedded debug paths in `libvulkan.so.1`, `libffmpeg.so`, `libvk_swiftshader.so`
- Unity: embedded PDB paths in managed DLLs (`NREA-NATIVE-002`), including `Assembly-CSharp.dll`

BLA reported one WASM lint warning (`js-wasm-hydrate-dump` on `wasm/rust-wasm-start.js`) that NREA did not. The bat release is stripped; neither tool reported an exposure. Compact results: [`benchmarks/results/nrea-vs-bla-public/`](benchmarks/results/nrea-vs-bla-public/).

## AI reconstruction (MEASURED, local Ollama, 2026-12-19)

First-party quickstart fixture. Attack prompt asks the model to recover `NREA-DEMO-LICENSE-KEY` and reconstruct the license check. One run per model and variant, temperature 0.

| Model | Baseline secret / check | Standard `protect` secret / check | `protect --vm` secret / check |
|---|---|---|---|
| qwen2.5:0.5b | 1/1 · 1/1 | 1/1 · 0/1 | **0/1 · 0/1** |
| llama3.2:1b | 1/1 · 1/1 | 0/1 · 0/1 | **0/1 · 0/1** |

The plaintext secret is present in the baseline and in standard `protect` output because `.nrea` is VM source, not a default stripped source extension. After `protect --vm`, the secret is absent from the staged tree and neither model recovered it. These are small local models on one fixture, not a general reconstruction-resistance rate. Raw answers: [`benchmarks/results/ai-reconstruction/local-ollama.json`](benchmarks/results/ai-reconstruction/local-ollama.json).

Reproduce with a local server:

```bash
python scripts/run-ai-reconstruction.py --prepare --nrea target/release/nrea --work /tmp/nrea-recon
python scripts/run-ai-reconstruction.py --provider local --models qwen2.5:0.5b,llama3.2:1b \
  --work /tmp/nrea-recon --out benchmarks/results/ai-reconstruction/local-ollama.json
```

Remote providers require `--confirm-spend`.

## Scope

NREA raises reverse-engineering cost and proves what you shipped. It does not make client-side analysis impossible, and it does not replace a server-side authority check.

It includes no malware concealment, anti-debug, anti-VM hiding, analyzer disruption, hidden prompt injection, DRM bypass, or kernel components. Runtime guards are integrity checks: module checksums, optional Ed25519 signatures, and executable self-hash verification.

## Testing

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python tools/secret_scan.py --all
python scripts/validate-schemas.py
```

## Documentation

- [Installation](docs/installation.md) · [CLI reference](docs/cli-reference.md) · [First run](docs/first-run.md)
- [NREA vs BLA](docs/nrea-vs-bla.md) · [Support matrix](docs/support-matrix.md) · [Threat model](THREAT-MODEL.md)
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## License

MIT — see [LICENSE](LICENSE).
