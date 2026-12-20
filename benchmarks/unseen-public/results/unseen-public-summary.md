# Unseen public licensed dataset results

Generated: `2026-12-20T14:32:37Z`  
NREA: `nrea 2.1.0`  
Measurement: **MEASURED**

Labels were frozen by independent file inspection before NREA ran.
Native NREA scoring keeps built-in secret rules enabled and ignores
`NREA-EXT-*` adapter hits. Scores are labeled-case metrics on public
unseen trees, not a claim of production detection rates.

## Aggregate labeled-case scores

- Cases: 509 (positive 294, negative 210, unsupported 5)
- TP 279 / FP 22 / FN 15 / TN 188
- Precision 0.92691 / Recall 0.94898 / F1 0.937815
- Scan wall time: 47.831072 s
- Complete scans: 20 / 22

## Per-project scores

| Project | License | SHA / artifact | TP | FP | FN | TN | F1 | Complete | Seconds | Findings |
|---|---|---|---:|---:|---:|---:|---:|---|---:|---:|
| `crafty` | MIT | `f3982baa51af` | 12 | 2 | 0 | 8 | 0.923077 | True | 1.886025 | 126 |
| `kivy` | MIT | `9cd93ab98383` | 12 | 1 | 0 | 9 | 0.96 | True | 2.093989 | 601 |
| `haxeflixel` | MIT | `3fda242e6e98` | 0 | 1 | 12 | 9 | None | True | 1.86317 | 2 |
| `jquery` | MIT | `1bb74a971d61` | 12 | 1 | 0 | 9 | 0.96 | True | 1.82775 | 247 |
| `lodash` | MIT | `2b5e6f7399a7` | 12 | 1 | 0 | 9 | 0.96 | True | 1.950619 | 53 |
| `axios` | MIT | `d0b4227ce75f` | 13 | 1 | 0 | 9 | 0.962963 | True | 2.103304 | 313 |
| `preact` | MIT | `de320a8d1ddd` | 12 | 1 | 0 | 9 | 0.96 | True | 1.953655 | 251 |
| `esbuild` | MIT | `f6058f8364fe` | 12 | 1 | 3 | 9 | 0.857143 | True | 2.628096 | 356 |
| `serde-json` | Apache-2.0 | `fb0e0849a5f3` | 12 | 3 | 0 | 7 | 0.888889 | True | 1.795748 | 77 |
| `alacritty` | Apache-2.0 | `3eb15387addf` | 12 | 1 | 0 | 9 | 0.96 | True | 2.268752 | 90 |
| `hyperium-http` | Apache-2.0 | `fcb93d90bb82` | 12 | 1 | 0 | 9 | 0.96 | True | 1.834709 | 38 |
| `plyer` | MIT | `4853b3a92a78` | 12 | 1 | 0 | 9 | 0.96 | True | 1.864501 | 220 |
| `cordova-android` | Apache-2.0 | `d36de84dcc85` | 12 | 1 | 0 | 9 | 0.96 | False | 1.807409 | 127 |
| `werkzeug` | BSD-3-Clause | `0f43c6ebd426` | 12 | 1 | 0 | 9 | 0.96 | True | 1.903119 | 145 |
| `httpx` | BSD-3-Clause | `e347fb5e93b9` | 12 | 1 | 0 | 9 | 0.96 | True | 1.838323 | 63 |
| `black` | MIT | `c518f0f3ee40` | 12 | 1 | 0 | 9 | 0.96 | False | 1.975933 | 488 |
| `cobra` | Apache-2.0 | `7e347144575b` | 12 | 1 | 0 | 9 | 0.96 | True | 1.999675 | 38 |
| `bubbletea` | MIT | `5fa601554ac5` | 12 | 1 | 0 | 9 | 0.96 | True | 6.945398 | 139 |
| `logrus` | MIT | `4d34fabd0cba` | 12 | 1 | 0 | 7 | 0.96 | True | 1.96 | 56 |
| `jquery-npm-3.7.1` | MIT | `68a9f787516d` | 14 | 0 | 0 | 6 | 1.0 | True | 1.738221 | 119 |
| `lodash-npm-4.17.21` | MIT | `6a087ac9e570` | 12 | 0 | 0 | 6 | 1.0 | True | 1.834814 | 1047 |
| `preact-npm-10.26.4` | MIT | `3ee2f67884ec` | 36 | 0 | 0 | 10 | 1.0 | True | 1.757864 | 90 |

## Failure modes

| Project | Path | Label | Mode | Observed |
|---|---|---|---|---|
| `crafty` | `.gitignore` | None | false-positive | metadata-exposure |
| `crafty` | `dist/crafty-min.js` | None | false-positive | source-exposure |
| `kivy` | `.gitignore` | None | false-positive | metadata-exposure |
| `haxeflixel` | `flixel/FlxBasic.hx` | source-exposure | false-negative | none |
| `haxeflixel` | `flixel/FlxCamera.hx` | source-exposure | false-negative | none |
| `haxeflixel` | `flixel/FlxG.hx` | source-exposure | false-negative | none |
| `haxeflixel` | `flixel/FlxGame.hx` | source-exposure | false-negative | none |
| `haxeflixel` | `flixel/FlxObject.hx` | source-exposure | false-negative | none |
| `haxeflixel` | `flixel/FlxSprite.hx` | source-exposure | false-negative | none |
| `haxeflixel` | `flixel/FlxState.hx` | source-exposure | false-negative | none |
| `haxeflixel` | `flixel/FlxStrip.hx` | source-exposure | false-negative | none |
| `haxeflixel` | `flixel/FlxSubState.hx` | source-exposure | false-negative | none |
| `haxeflixel` | `flixel/animation/FlxAnimation.hx` | source-exposure | false-negative | none |
| `haxeflixel` | `flixel/animation/FlxAnimationController.hx` | source-exposure | false-negative | none |
| `haxeflixel` | `flixel/animation/FlxBaseAnimation.hx` | source-exposure | false-negative | none |
| `haxeflixel` | `.gitignore` | None | false-positive | metadata-exposure |
| `jquery` | `.gitignore` | None | false-positive | metadata-exposure |
| `lodash` | `.gitignore` | None | false-positive | metadata-exposure |
| `axios` | `.gitignore` | None | false-positive | metadata-exposure |
| `preact` | `.gitignore` | None | false-positive | metadata-exposure |
| `esbuild` | `scripts/end-to-end-tests.js` | inline-source-map | false-negative | source-exposure |
| `esbuild` | `scripts/js-api-tests.js` | inline-source-map | false-negative | source-exposure |
| `esbuild` | `scripts/verify-source-map.js` | inline-source-map | false-negative | source-exposure |
| `esbuild` | `.gitignore` | None | false-positive | metadata-exposure |
| `serde-json` | `.gitignore` | None | false-positive | metadata-exposure |
| `serde-json` | `fuzz/.gitignore` | None | false-positive | metadata-exposure |
| `serde-json` | `tests/crate/.gitignore` | None | false-positive | metadata-exposure |
| `alacritty` | `.gitignore` | None | false-positive | metadata-exposure |
| `hyperium-http` | `.gitignore` | None | false-positive | metadata-exposure |
| `plyer` | `.gitignore` | None | false-positive | metadata-exposure |
| `cordova-android` | `.gitignore` | None | false-positive | metadata-exposure |
| `werkzeug` | `.gitignore` | None | false-positive | metadata-exposure |
| `httpx` | `.gitignore` | None | false-positive | metadata-exposure |
| `black` | `.gitignore` | None | false-positive | metadata-exposure |
| `cobra` | `.gitignore` | None | false-positive | metadata-exposure |
| `bubbletea` | `.gitignore` | None | false-positive | metadata-exposure |
| `logrus` | `.gitignore` | None | false-positive | metadata-exposure |

## Reproduce

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/unseen-public/pin.py
python3 benchmarks/unseen-public/inspect.py
python3 benchmarks/unseen-public/run.py --nrea ./target/release/nrea
python3 tools/secret_scan.py --worktree
```

