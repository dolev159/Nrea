# Public corpus: NREA vs BLA (MEASURED)

Generated 2026-12-19T22:05:47Z. Reproduce with `python scripts/compare_public_corpus.py`.

| Corpus | Kind | NREA findings | BLA inspect-release | NREA complete |
|---|---|---|---|---|
| `mdn-webassembly-examples` | wasm | 5 | 0 | False |
| `electron-minimal-repro` | electron | 2 | 0 | True |
| `phaser-3.80.1` | javascript-game-engine | 2085 | 16 | False |
| `godot-demo-projects` | godot | 50 | 0 | True |

BLA misses source files, Godot project scripts, and WASM metadata that NREA reports.
