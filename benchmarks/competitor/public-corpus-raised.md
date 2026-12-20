# Public corpus: NREA vs BLA (MEASURED)

Generated 2026-12-19T23:52:46Z. Reproduce with `python scripts/compare_public_corpus.py`.

| Corpus | Kind | NREA findings | BLA inspect-release | NREA complete | BLA status |
|---|---|---|---|---|---|
| `mdn-webassembly-examples` | wasm | 5 | 0 | False | complete |
| `electron-minimal-repro` | electron | 2 | 0 | True | complete |
| `phaser-3.80.1` | javascript-game-engine | 2085 | 16 | True | partial |
| `godot-demo-projects` | godot | 50 | 0 | True | complete |

Finding counts are not accuracy scores. Incomplete scans list skip reasons in the JSON.
BLA `inspect-release` is scoped to map/JS/TS/CSS exposure; NREA also reports shipped source and WASM metadata.
See `docs/competitor-comparison-v2.md` for labeled precision/recall and manual validation.
