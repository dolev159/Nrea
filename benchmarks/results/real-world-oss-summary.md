# Real-world public OSS scan results

Generated: `2026-12-20T13:19:59Z`  
Scanner: `nrea 2.0.0`  
Measurement: **MEASURED**

These scans ran the freshly built `./target/release/nrea` binary against
shallow clones of public GitHub repositories pinned to exact commit SHAs.
Finding counts are exposure observations on source trees, not precision or recall.
Raw evidence strings are omitted; spot-check notes keep only redacted snippets and SHA-256 hashes.

## Aggregate

- Projects in manifest: 70
- Successfully scanned: 70
- Clone or scan failures: 0
- Complete scans: 52
- Incomplete scans: 18
- Total files counted in clones: 349961
- Total NREA findings: 105131
- Findings by severity: `{"critical": 92, "high": 101126, "low": 1087, "medium": 2826}`
- Findings by category: `{"architecture-advisory": 76, "asset-exposure": 202, "config-exposure": 153, "debug-posture": 117, "debug-symbol-exposure": 57, "documentation-exposure": 2315, "integrity-missing": 70, "metadata-exposure": 925, "secret-exposure": 540, "source-exposure": 100379, "source-map-exposure": 287, "wasm-metadata": 10}`
- Scan wall time: 323.942026 s
- Clone wall time: 197.155076 s

## Host adapters

- Gitleaks on PATH: True
- Gitleaks version: `8.30.1`
- Note: gitleaks was installed on PATH during the measured scans, so NREA-EXT-GITLEAKS findings are included.

## Per-project results

| ID | Category | License | SHA | Files | Findings | Complete | Scan s | Exit | Status |
|---|---|---|---|---:|---:|---|---:|---:|---|
| `godot` | games | MIT | `1c20993ef387` | 14486 | 9045 | False | 14.072272 | 1 | EVALUATED |
| `bevy` | games | Apache-2.0 | `addd6a4822e8` | 3355 | 2115 | True | 3.85817 | 1 | EVALUATED |
| `godot-demo-projects` | games | MIT | `64e8cd6dd149` | 4104 | 51 | False | 7.67804 | 1 | EVALUATED |
| `sdl` | games | Zlib | `aaf6c03b93e4` | 2432 | 1662 | True | 4.044766 | 1 | EVALUATED |
| `raylib` | games | Zlib | `0a770487ac6e` | 1401 | 377 | True | 3.802686 | 1 | EVALUATED |
| `phaser` | games | MIT | `f23171b8caf4` | 3798 | 2290 | True | 3.294412 | 1 | EVALUATED |
| `pixijs` | games | MIT | `faa85b9db465` | 3940 | 1675 | True | 2.646482 | 1 | EVALUATED |
| `gdevelop` | games | MIT | `05fe2942143e` | 6918 | 3693 | False | 17.440475 | 1 | EVALUATED |
| `veloren` | games | GPL-3.0 | `35a75d57375a` | 11850 | 1032 | True | 9.027817 | 1 | EVALUATED |
| `supertux` | games | GPL-3.0 | `12c499b8bdc5` | 6331 | 1074 | True | 5.682056 | 1 | EVALUATED |
| `endless-sky` | games | GPL-3.0 | `5ce50d2f8aa9` | 8104 | 542 | True | 3.455601 | 1 | EVALUATED |
| `mindustry` | games | GPL-3.0 | `19a0f40d4451` | 4265 | 875 | True | 3.303432 | 1 | EVALUATED |
| `love2d` | games | Zlib | `ad0304f286a8` | 1251 | 996 | False | 3.861967 | 1 | EVALUATED |
| `playcanvas` | games | MIT | `02f355152a79` | 3853 | 2033 | True | 12.098922 | 1 | EVALUATED |
| `babylonjs` | games | Apache-2.0 | `509d03ff874b` | 10195 | 6276 | True | 12.716292 | 1 | EVALUATED |
| `doom` | games | GPL-2.0 | `a77dfb96cb91` | 165 | 147 | True | 2.058898 | 1 | EVALUATED |
| `chocolate-doom` | games | GPL-2.0 | `aefc7c0e0175` | 733 | 596 | True | 2.273509 | 1 | EVALUATED |
| `libgdx` | games | Apache-2.0 | `3879c4e3d59c` | 3859 | 3069 | True | 3.585753 | 1 | EVALUATED |
| `melonjs` | games | MIT | `5d64a6891566` | 3394 | 1203 | True | 3.561629 | 1 | EVALUATED |
| `sfml` | games | Zlib | `e4bea241d624` | 831 | 580 | True | 3.068492 | 1 | EVALUATED |
| `electron-fiddle` | desktop | MIT | `86e1c1f1648e` | 1142 | 711 | False | 3.005571 | 1 | EVALUATED |
| `tauri` | desktop | Apache-2.0 | `cb5c75809fd0` | 1127 | 532 | False | 2.807707 | 1 | EVALUATED |
| `marktext` | desktop | MIT | `b35418715b83` | 2154 | 1573 | True | 2.911411 | 1 | EVALUATED |
| `zettlr` | desktop | GPL-3.0 | `0d6f36fccba5` | 995 | 574 | True | 3.318094 | 1 | EVALUATED |
| `keepassxc` | desktop | GPL-2.0-or-later | `ba978178bff9` | 1518 | 923 | False | 6.76849 | 1 | EVALUATED |
| `drawio` | desktop | Apache-2.0 | `a8eacfb7a481` | 3395 | 1086 | False | 7.881479 | 1 | EVALUATED |
| `obs-studio` | desktop | GPL-2.0 | `8057a2e642bd` | 5272 | 1765 | True | 3.427628 | 1 | EVALUATED |
| `audacity` | desktop | GPL-3.0 | `be52ddb01954` | 5532 | 4322 | True | 6.350021 | 1 | EVALUATED |
| `notepad-plus-plus` | desktop | GPL-3.0 | `1c7b23e4e52a` | 2497 | 888 | False | 3.273776 | 1 | EVALUATED |
| `express` | web | MIT | `43fca52d28a4` | 216 | 2 | True | 2.101176 | 0 | EVALUATED |
| `nextjs` | web | MIT | `b1679ee0ad73` | 37391 | 19091 | False | 15.855475 | 1 | EVALUATED |
| `react` | web | MIT | `b8346a23d1f3` | 7353 | 4069 | True | 6.094039 | 1 | EVALUATED |
| `vue` | web | MIT | `f6d7e14af7f5` | 705 | 507 | True | 2.292385 | 1 | EVALUATED |
| `svelte` | web | MIT | `bf46b8ef577f` | 10758 | 6047 | True | 3.069576 | 1 | EVALUATED |
| `nestjs` | web | MIT | `5c944ceeb8ed` | 2842 | 2435 | True | 2.417814 | 1 | EVALUATED |
| `vite` | web | MIT | `e89f649086e1` | 3059 | 1078 | False | 2.814713 | 1 | EVALUATED |
| `webpack` | web | MIT | `3b6456a37bfa` | 117066 | 430 | False | 14.845732 | 1 | EVALUATED |
| `django` | web | BSD-3-Clause | `75c356457b9c` | 7109 | 2957 | False | 3.745567 | 1 | EVALUATED |
| `flask` | web | BSD-3-Clause | `49943b5a9441` | 236 | 94 | True | 2.04617 | 1 | EVALUATED |
| `fastapi` | web | MIT | `48f3584d8bf2` | 3304 | 1285 | True | 2.765518 | 1 | EVALUATED |
| `gin` | web | MIT | `fb80bbdcf8d2` | 130 | 110 | True | 7.063517 | 1 | EVALUATED |
| `fiber` | web | MIT | `adf3c354ad9f` | 670 | 627 | True | 4.298735 | 1 | EVALUATED |
| `fastify` | web | MIT | `823281459d16` | 404 | 42 | True | 2.051739 | 1 | EVALUATED |
| `requests` | python | Apache-2.0 | `76dfda3dbbe3` | 128 | 49 | True | 1.980554 | 1 | EVALUATED |
| `click` | python | BSD-3-Clause | `656c391b60c9` | 179 | 94 | True | 2.073326 | 1 | EVALUATED |
| `httpie` | python | BSD-3-Clause | `5b604c37c6c6` | 265 | 148 | True | 2.007239 | 1 | EVALUATED |
| `ripgrep` | rust | MIT | `3e85c6c148fd` | 230 | 109 | True | 1.98812 | 1 | EVALUATED |
| `fd` | rust | Apache-2.0 | `d5e53849ce96` | 61 | 27 | True | 1.956672 | 1 | EVALUATED |
| `bat` | rust | Apache-2.0 | `486090bdb6aa` | 932 | 121 | True | 7.114087 | 1 | EVALUATED |
| `clap` | rust | Apache-2.0 | `275db34ea9ac` | 645 | 341 | True | 2.242632 | 1 | EVALUATED |
| `tokio` | rust | MIT | `cd3089e91e79` | 900 | 828 | True | 2.124739 | 1 | EVALUATED |
| `helix` | rust | MPL-2.0 | `ffcec2edeb99` | 2016 | 476 | True | 2.483767 | 1 | EVALUATED |
| `fzf` | go | MIT | `9438a918fbde` | 164 | 105 | True | 6.599086 | 1 | EVALUATED |
| `gh-cli` | go | MIT | `c74e78b8edd6` | 1728 | 1466 | False | 16.256716 | 1 | EVALUATED |
| `lazygit` | go | MIT | `34d4b7a19338` | 2867 | 2542 | True | 2.997285 | 1 | EVALUATED |
| `starship` | rust | ISC | `0b9c6b064373` | 834 | 267 | False | 2.393793 | 1 | EVALUATED |
| `gson` | java | Apache-2.0 | `e44a74aa3147` | 320 | 337 | False | 2.113406 | 1 | EVALUATED |
| `okhttp` | java | Apache-2.0 | `c7ec98ed33c5` | 845 | 975 | True | 2.389722 | 1 | EVALUATED |
| `spring-petclinic` | java | Apache-2.0 | `3be767b4d6eb` | 134 | 57 | True | 2.121784 | 1 | EVALUATED |
| `powershell` | dotnet | MIT | `6460b241f929` | 4579 | 1295 | False | 4.116812 | 1 | EVALUATED |
| `nginx` | c-cpp | BSD-2-Clause | `b4cf1d277be3` | 544 | 415 | True | 2.446838 | 1 | EVALUATED |
| `git` | c-cpp | GPL-2.0 | `be38539fbd77` | 4878 | 1059 | False | 3.706806 | 1 | EVALUATED |
| `jq` | c-cpp | MIT | `dd3604ae37f8` | 439 | 92 | True | 2.254054 | 1 | EVALUATED |
| `flutter-samples` | mobile | BSD-3-Clause | `6e54d9000b5d` | 2887 | 510 | True | 2.957949 | 1 | EVALUATED |
| `android-architecture-samples` | mobile | Apache-2.0 | `ee66e1526b84` | 119 | 67 | True | 2.002538 | 1 | EVALUATED |
| `android-sunflower` | mobile | Apache-2.0 | `2a357a31551b` | 162 | 76 | True | 2.278996 | 1 | EVALUATED |
| `android-compose-samples` | mobile | Apache-2.0 | `924e1b5587f5` | 1016 | 436 | True | 2.881224 | 1 | EVALUATED |
| `nowinandroid` | mobile | Apache-2.0 | `2982e63cb691` | 715 | 420 | True | 2.317328 | 1 | EVALUATED |
| `ionic-framework` | mobile | MIT | `8f055aa32b12` | 10692 | 1919 | True | 3.770008 | 1 | EVALUATED |
| `react-native-paper` | mobile | MIT | `0df5e655bf87` | 1542 | 421 | True | 3.628541 | 1 | EVALUATED |

## Incomplete scans

### `godot`

- skipped `modules/zip/tests/data/test.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- note: Godot PCK 'misc/dist/apple_embedded_xcode/data.pck' could not be inspected: archive file is empty (not a readable Godot PCK archive)
- note: Native binary 'modules/gdscript/tests/scripts/analyzer/errors/abstract_methods.out' could not be inspected: not a readable PE/ELF/Mach-O native binary: unrecognized magic bytes ...
- note: Native binary 'modules/gdscript/tests/scripts/analyzer/errors/annotation_non_constant_parameter.out' could not be inspected: not a readable PE/ELF/Mach-O native binary: unrecogn...
- note: Native binary 'modules/gdscript/tests/scripts/analyzer/errors/assign_constant.out' could not be inspected: not a readable PE/ELF/Mach-O native binary: unrecognized magic bytes [...

### `godot-demo-projects`

- skipped `loading/runtime_save_load/examples/misc/example.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `xr/openxr_spectator_view/openxr_spectator_view_demo.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- note: Packed archive 'loading/runtime_save_load/examples/misc/example.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: Packed archive 'xr/openxr_spectator_view/openxr_spectator_view_demo.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: 2 packed archive(s) were not inspected; see completeness.skipped.
- note: 3 entries were skipped (symlinks/reparse points, limits, unreadable or uninspected content); see completeness.skipped.

### `gdevelop`

- skipped `newIDE/app/scripts/external-libs/zip.js.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `newIDE/app/scripts/external-libs/zlib-asm.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `newIDE/electron-app/app/extensions/ReactDeveloperTools.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- note: Packed archive 'newIDE/app/scripts/external-libs/zip.js.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: Packed archive 'newIDE/app/scripts/external-libs/zlib-asm.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: Packed archive 'newIDE/electron-app/app/extensions/ReactDeveloperTools.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: 3 packed archive(s) were not inspected; see completeness.skipped.

### `love2d`

- skipped `testing/resources/test.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- note: Packed archive 'testing/resources/test.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: 1 packed archive(s) were not inspected; see completeness.skipped.
- note: 2 entries were skipped (symlinks/reparse points, limits, unreadable or uninspected content); see completeness.skipped.

### `electron-fiddle`

- skipped `packages/app/src/fiddle/test-fixtures/minimal-repro.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `packages/core/tests/fixtures/electron-v12.0.15.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `packages/core/tests/fixtures/electron-v13.1.7.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- note: Packed archive 'packages/app/src/fiddle/test-fixtures/minimal-repro.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: Packed archive 'packages/core/tests/fixtures/electron-v12.0.15.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: Packed archive 'packages/core/tests/fixtures/electron-v13.1.7.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: 3 packed archive(s) were not inspected; see completeness.skipped.

### `tauri`

- skipped `crates/tauri/test/updater/fixture/archives/archive.windows.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- note: Packed archive 'crates/tauri/test/updater/fixture/archives/archive.windows.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: 1 packed archive(s) were not inspected; see completeness.skipped.
- note: 2 entries were skipped (symlinks/reparse points, limits, unreadable or uninspected content); see completeness.skipped.

### `keepassxc`

- skipped `share/windows/installer-wizard.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- note: Packed archive 'share/windows/installer-wizard.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: 1 packed archive(s) were not inspected; see completeness.skipped.
- note: 2 entries were skipped (symlinks/reparse points, limits, unreadable or uninspected content); see completeness.skipped.

### `drawio`

- note: Java archive 'etc/build/compiler.jar': nested archive entry 'externs.zip' was not inspected; nested archives are reported as partially inspected
- note: Java archive 'src/main/webapp/WEB-INF/lib/ehcache-3.8.1.jar': nested archive entry 'org/ehcache/sizeof/impl/sizeof-agent.jar' was not inspected; nested archives are reported as ...
- note: Java archive inspection was incomplete because one or more archive entries could not be fully inspected.
- note: 1 entries were skipped (symlinks/reparse points, limits, unreadable or uninspected content); see completeness.skipped.

### `notepad-plus-plus`

- skipped `PowerEditor/scintilla.original.forUpdating/lexilla560.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `PowerEditor/scintilla.original.forUpdating/scintilla570.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- note: Packed archive 'PowerEditor/scintilla.original.forUpdating/lexilla560.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: Packed archive 'PowerEditor/scintilla.original.forUpdating/scintilla570.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: 2 packed archive(s) were not inspected; see completeness.skipped.
- note: 3 entries were skipped (symlinks/reparse points, limits, unreadable or uninspected content); see completeness.skipped.

### `nextjs`

- skipped `.claude/skills`: symlink or reparse point not followed
- skipped `readme.md`: symlink or reparse point not followed
- skipped `test/development/app-dir/hmr-symlink/app/symlink-chain/page.tsx`: symlink or reparse point not followed
- skipped `test/development/app-dir/hmr-symlink/app/symlink-link/page.tsx`: symlink or reparse point not followed
- skipped `test/e2e/app-dir/next-condition/fixtures/instrumentation/sym-linked-packages`: symlink or reparse point not followed
- skipped `test/e2e/app-dir/next-condition/fixtures/middleware/sym-linked-packages`: symlink or reparse point not followed
- note: Packed archive 'examples/cms-kontent-ai/kontent-ai-backup.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: Packed archive 'examples/cms-sitefinity/sitefinity/SitefinityExport.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: Packed archive 'test/e2e/link-on-navigate-prop/public/zip.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: Packed archive 'turbopack/crates/turbopack-go/tests/dependency-proxy/example.com/library/@v/v1.0.0.zip' was not inspected by the built-in scanner; results for its contents are n...

### `vite`

- skipped `packages/vite/src/node/__tests__/fixtures/config/root-resolution/link`: symlink or reparse point not followed
- skipped `playground/glob-import/root/follow-symlinks/linked/my-lib`: symlink or reparse point not followed
- skipped `playground/preserve-symlinks/module-a/linked.js`: symlink or reparse point not followed
- skipped `playground/ssr-wasm/src/add.wasm`: symlink or reparse point not followed
- skipped `playground/ssr-wasm/src/imports.js`: symlink or reparse point not followed
- skipped `playground/ssr-wasm/src/light-with-imports.wasm`: symlink or reparse point not followed
- note: WebAssembly metadata incomplete for 'playground/fs-serve/root/unsafe.wasm': not a core WebAssembly version 1 module.
- note: 7 entries were skipped (symlinks/reparse points, limits, unreadable or uninspected content); see completeness.skipped.

### `webpack`

- note: WebAssembly metadata incomplete for 'test/configCases/cache-filesystem/dependencies/bar19.wasm': truncated header.
- note: WebAssembly metadata incomplete for 'test/configCases/errors/module-parse-error/broken.wasm': section extends beyond module.
- note: WebAssembly metadata incomplete for 'test/configCases/errors/sync-wasm-generate-error/broken.wasm': section extends beyond module.
- note: 1 entries were skipped (symlinks/reparse points, limits, unreadable or uninspected content); see completeness.skipped.

### `django`

- skipped `tests/fixtures/fixtures/dotted.folder/fixture2.json.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `tests/fixtures/fixtures/fixture4.json.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `tests/fixtures/fixtures/fixture5.json.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `tests/utils_tests/archives/foobar.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `tests/utils_tests/archives/leadpath_foobar.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `tests/utils_tests/traversal_archives/traversal_disk_win.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- note: Packed archive 'tests/fixtures/fixtures/dotted.folder/fixture2.json.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: Packed archive 'tests/fixtures/fixtures/fixture4.json.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: Packed archive 'tests/fixtures/fixtures/fixture5.json.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: Packed archive 'tests/utils_tests/archives/foobar.zip' was not inspected by the built-in scanner; results for its contents are not claimed.

### `gh-cli`

- skipped `pkg/cmd/attestation/test/data/gh_2.60.1_windows_arm64.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `pkg/cmd/attestation/test/data/github_release_artifact.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `pkg/cmd/attestation/test/data/github_release_artifact_invalid.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- note: Packed archive 'pkg/cmd/attestation/test/data/gh_2.60.1_windows_arm64.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: Packed archive 'pkg/cmd/attestation/test/data/github_release_artifact.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: Packed archive 'pkg/cmd/attestation/test/data/github_release_artifact_invalid.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: 3 packed archive(s) were not inspected; see completeness.skipped.

### `starship`

- skipped `docs/guide/README.md`: symlink or reparse point not followed
- skipped `docs/public/config-schema.json`: symlink or reparse point not followed
- skipped `docs/public/icon.png`: symlink or reparse point not followed
- skipped `docs/public/install.sh`: symlink or reparse point not followed
- skipped `docs/public/logo.png`: symlink or reparse point not followed
- skipped `docs/public/logo.svg`: symlink or reparse point not followed
- note: Native binary 'src/test/fixtures/git-repo-sha256.bundle' could not be inspected: not a readable PE/ELF/Mach-O native binary: unrecognized magic bytes [23, 20, 76, 33]
- note: Native binary 'src/test/fixtures/git-repo.bundle' could not be inspected: not a readable PE/ELF/Mach-O native binary: unrecognized magic bytes [23, 20, 76, 32]
- note: Native binary 'src/test/fixtures/hg-repo.bundle' could not be inspected: not a readable PE/ELF/Mach-O native binary: unrecognized magic bytes [48, 47, 32, 30]
- note: 3 native binary/binaries could not be inspected; see completeness.notes for per-file reasons.

### `gson`

- skipped `metrics/src/main/resources/ParseBenchmarkData.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- note: Packed archive 'metrics/src/main/resources/ParseBenchmarkData.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: 1 packed archive(s) were not inspected; see completeness.skipped.
- note: 2 entries were skipped (symlinks/reparse points, limits, unreadable or uninspected content); see completeness.skipped.

### `powershell`

- skipped `test/powershell/engine/Help/assets/Microsoft.PowerShell.Archive_eb74e8da-9ae2-482a-a648-e96550fb8733_en-US_HelpContent.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `test/powershell/engine/Help/assets/Microsoft.PowerShell.Core_00000000-0000-0000-0000-000000000000_en-US_HelpContent.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `test/powershell/engine/Help/assets/Microsoft.PowerShell.Diagnostics_ca046f10-ca64-4740-8ff9-2565dba61a4f_en-US_helpcontent.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `test/powershell/engine/Help/assets/Microsoft.PowerShell.Host_56d66100-99a0-4ffc-a12d-eee9a6718aef_en-US_helpcontent.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `test/powershell/engine/Help/assets/Microsoft.PowerShell.Management_eefcb906-b326-4e99-9f54-8b4bb6ef3c6d_en-US_helpcontent.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `test/powershell/engine/Help/assets/Microsoft.PowerShell.Security_a94c8c7e-9810-47c0-b8af-65089c13a35a_en-US_helpcontent.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- note: Packed archive 'test/powershell/engine/Help/assets/Microsoft.PowerShell.Archive_eb74e8da-9ae2-482a-a648-e96550fb8733_en-US_HelpContent.zip' was not inspected by the built-in sca...
- note: Packed archive 'test/powershell/engine/Help/assets/Microsoft.PowerShell.Core_00000000-0000-0000-0000-000000000000_en-US_HelpContent.zip' was not inspected by the built-in scanne...
- note: Packed archive 'test/powershell/engine/Help/assets/Microsoft.PowerShell.Diagnostics_ca046f10-ca64-4740-8ff9-2565dba61a4f_en-US_helpcontent.zip' was not inspected by the built-in...
- note: Packed archive 'test/powershell/engine/Help/assets/Microsoft.PowerShell.Host_56d66100-99a0-4ffc-a12d-eee9a6718aef_en-US_helpcontent.zip' was not inspected by the built-in scanne...

### `git`

- skipped `RelNotes`: symlink or reparse point not followed
- skipped `subprojects/git-gui`: symlink or reparse point not followed
- skipped `subprojects/gitk`: symlink or reparse point not followed
- skipped `t/t5003/infozip-symlinks.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `t/t5004/big-pack.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- skipped `t/t5004/empty.zip`: packed archive is present but the built-in scanner does not inspect this format; contents are unsupported/uninspected and the scan is incomplete
- note: Packed archive 't/t5003/infozip-symlinks.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: Packed archive 't/t5004/big-pack.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: Packed archive 't/t5004/empty.zip' was not inspected by the built-in scanner; results for its contents are not claimed.
- note: 3 packed archive(s) were not inspected; see completeness.skipped.


## Spot-check notes

Each scanned project includes up to four sampled findings. Verdicts are
source-tree observations: `tp-source-tree` means readable source is present,
which is expected on a public checkout and is not a packaged-release score.

### `godot`

- `NREA-EXT-GITLEAKS` `tests/data/crypto/in.key` — tp-test-fixture: Spot-checked: tests/data/crypto/in.key exists and contains a PEM private-key header used as Godot crypto test data. (evidence sha256 `8cf42b4ea217d3f26a438b5acc571fcf15659bc12d5baeb96830a0aba3fdc4e7`)
- `NREA-SEC-001` `tests/data/crypto/in.key` — tp-test-fixture: Spot-checked: tests/data/crypto/in.key exists and contains a PEM private-key header used as Godot crypto test data. (evidence sha256 `449bf3178d8de1a182c350291f72f6ab3f10865e06cd8bb041727eb335286b9c`)
- `NREA-SRC-001` `core/config/engine.cpp` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `dc7059ea72f8db6587bb535b8063d78975ead8578ac77b472b0f701b979798f5`)
- `NREA-DBG-002` `misc/dist/macos/editor_debug.entitlements` — tp-or-debug-posture: Native/debug artifact or posture finding on a public source or vendor tree. (evidence sha256 `99402c40ad9c7ab4bbab7014ea5a1fe7c063569d397672f9b6537ae7e343662e`)

### `bevy`

- `NREA-SRC-001` `.github/start-wasm-example/playwright.config.ts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `96a87220ee27c406cc70a195bf4af715b4f819e8ebe808a5f93055fad4c2cc3a`)
- `NREA-EXT-GITLEAKS` `crates/bevy_core_pipeline/src/core_2d/mod.rs` — possible-fp: Spot-checked: Gitleaks generic-api-key matched Bevy pipeline source at line 168; the line is ordinary source, not an API-key assignment. (evidence sha256 `64d4440bafa40ffe7b7ffb8f258d2922049543a34d44af6fa14bc49081ec4991`)
- `NREA-JAR-002` `examples/mobile/android/gradle/wrapper/gradle-wrapper.jar` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `c986c2022663bb9378ccd6fb6a3b3e3f34350ac083ff89399658c6fde8138e66`)
- `NREA-JAR-004` `examples/mobile/android/gradle/wrapper/gradle-wrapper.jar!org/gradle/internal/file/PathTraversalChecker.class` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `8031a5b9165ec168f3f8fcbf2fabf2893213deca2729ec38014f4ac4fa14ef1c`)

### `godot-demo-projects`

- `NREA-EXT-GITLEAKS` `3d/material_testers/backgrounds/experiment.hdr` — possible-fp: External Gitleaks adapter match on a public source file; sampled cases included generic-api-key hits without a live credential. (evidence sha256 `5bbacabeb7efce7f2beae87bee5a4b74f83cbb0a3fc34ca345d3339f0fc28cf8`)
- `NREA-SRC-001` `misc/os_test/CSharpTest.cs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `9114b038c05aea6740fccd9017d4f358af6bc087f1fce1bc10ebea32fc98fcb6`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `99825a22d16191bf6bc8e7cfcd247251cac1ef54837b805a7135002f0205078d`)
- `NREA-SRC-001` `mono/2.5d/addons/node25d-cs/Basis25D.cs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `fc12367e6e39b1abfdcd6dc95c94363d58b9f15f810995ffb468f459f34bd10b`)

### `sdl`

- `NREA-SRC-001` `.github/workflows/create-test-plan.py` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `28dd7d2f75cef5be05b2b409fd9ff35784e51dae91285ba3bf114f92d8a53444`)
- `NREA-JAR-002` `android-project/gradle/wrapper/gradle-wrapper.jar` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `378aabe52329842160ee9960a4f70f90eb65417cfe763acbe1966e239bd4e405`)
- `NREA-DBG-001` `src/dynapi/SDL_dynapi.sym` — tp-or-debug-posture: Native/debug artifact or posture finding on a public source or vendor tree. (evidence sha256 `bb039246c821fd927c876a391cdef1c7fdcbbabeaefb2f219fc6036e4ea6dd94`)
- `NREA-ASSET-001` `src/libm/math_private.h` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `5e7839e7ed026e35b66c602113f3eb5d9d9a160c6ea4de159ee0fec1353fdea5`)

### `raylib`

- `NREA-SRC-001` `examples/audio/audio_amp_envelope.c` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `be0419123edc94ff47e748d679ed1e83bac0dffac4b2c0de9e5df206a376997f`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `30dff977913c5ae73ee2960206cbbaaa2e52bed2ab47b76336d88acc8facefb2`)
- `NREA-ARCH-001` `src/external/miniaudio.h` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `7a787f5447175d77bfd411ecc12ad4a0b3b0e1aac91878a744f2cb0401a3ae94`)
- `NREA-SRC-001` `examples/audio/audio_mixed_processor.c` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `0e35d7ee6100cf3458fd227a8a1cca7b6ccd79539cd4795cb566c1d5cdfa0694`)

### `phaser`

- `NREA-SRC-001` `scripts/tsgen/src/Parser.ts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `c5a7351328b5168278299efd1251a8cc4dfcbbd3587135ac5051f963d424aead`)
- `NREA-EXT-GITLEAKS` `tests/loader/filetypes/PCTAtlasFile.test.js` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `5730b0b3bccf40d1d597fd7ceb7dc7fb6ac1c6d67ce290b01dc2f21bc724037f`)
- `NREA-MAP-001` `scripts/tsgen/bin/Parser.js.map` — tp: Source map artifact is present at the reported path. (evidence sha256 `c24eddbb13ca76ccfcec306bc4034928df81e69b58152d783e5a973f243ccb4e`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `eb5759b824a585777f525c51688637cedd22d4b2e83c214dd79ef01e0adafc4e`)

### `pixijs`

- `NREA-SRC-001` `.stackblitz/base/src/index.js` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `a7ce964958b3cecdb0d823be324daf20a0d30b64ab450bac5a17dc292efab540`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `b688a9953491fd924e4f4782cb7b3f87a74e59e91504f2468c08f954d29a97ba`)
- `NREA-SRC-001` `.stackblitz/bunny-mark/src/Bunny.js` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `2be1ef4db74b33dc009811624abd0826df7a2089023c1a9ada5c5fddd7fb31a6`)
- `NREA-SRC-001` `.stackblitz/bunny-mark/src/index.js` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `015cd09d5361aa097d71f97e078c0a4f0820a6ddba1ac44a9755e66b3d4279f6`)

### `gdevelop`

- `NREA-EXT-GITLEAKS` `newIDE/electron-app/app/Utils/DevServerHttpsConfiguration.js` — possible-fp: External Gitleaks adapter match on a public source file; sampled cases included generic-api-key hits without a live credential. (evidence sha256 `b2d4203373a559d17090daaa63fbfcb84877daa0b26539425c624cb70413bf8e`)
- `NREA-SEC-001` `newIDE/electron-app/app/Utils/DevServerHttpsConfiguration.js` — needs-review: Secret-rule hit; evidence redacted. Review whether this is live credential material or a detector match. (evidence sha256 `449bf3178d8de1a182c350291f72f6ab3f10865e06cd8bb041727eb335286b9c`)
- `NREA-SRC-001` `Core/GDCore/CommonTools.h` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `aabcdcc76692567df3f988a88bd686c3d7f9eb0eb896517064b7a328dee39271`)
- `NREA-MAP-001` `Extensions/Firebase/A_firebasejs/A_firebase-base.js.map` — tp: Source map artifact is present at the reported path. (evidence sha256 `eba7cbf693667488a7bba67e8fd692647aa7bd0857f2e341b208d03815caffc2`)

### `veloren`

- `NREA-SRC-001` `client/examples/chat_cli.rs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `883efa2e0445f4a37272b93cc70260abcaad592bef3887c0807021ccbd5d61f1`)
- `NREA-ASSET-001` `assets/voxygen/element/ui/chat/icons/private_small.png` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `d74c7a632caaf70e122b81b37dfd534f2478fa22208c65fc040f6dd0077478dd`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `7b72344916c4e5e5866e2a7d7f72ad6f7d6f82c8994bf358ec3e4cb79ae4d202`)
- `NREA-SRC-001` `client/i18n/src/analysis.rs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `e8ea9c262b932da8b61de489dd05ca60b81a348863e9107668fb9d95f808bfa1`)

### `supertux`

- `NREA-SRC-001` `external/SDL_SavePNG/main.c` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `2948d884681b85fb30597284db4998d881af7e2f61d312d034ac717e68a73e6e`)
- `NREA-ASSET-001` `data/images/engine/editor/secretarea.png` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `517be8c03e407e762849addd54258ddcbcd16a19fe0600312109519d233089cc`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `b087ddf79ef5381cd3d2631316c97c919a32e35b2882fc92994f77f1629b9fd7`)
- `NREA-SRC-001` `external/SDL_SavePNG/savepng.c` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `471a804bfca85eb0eb4f5021496a9180b3180539848307f0f9d716162bbdb720`)

### `endless-sky`

- `NREA-SRC-001` `source/AI.cpp` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `d1cb5d4d725597d924e4d655d0265f2a5996429d6afc981767fc929dba7ab084`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `2ece01bc4e6bc18eeeb096a624165ea3a6689dae469c3a5666a7cc6e43b12478`)
- `NREA-SRC-001` `source/AI.h` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `12216be5eec5a59a46d5a89d66187d14b0f67f2be937cc0136554571ae084905`)
- `NREA-SRC-001` `source/Account.cpp` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `07bc9c02a3f024e28dabe0730d481d008a37315d779210ce158e0a8f38e97b42`)

### `mindustry`

- `NREA-SRC-001` `android/src/mindustry/android/AndroidLauncher.java` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `a5b086fc34e6615fd9c05824f97850cae7f22daf6fb85a3f7a268e15b46f28d8`)
- `NREA-EXT-GITLEAKS` `core/assets/bundles/bundle_sr.properties` — possible-fp: External Gitleaks adapter match on a public source file; sampled cases included generic-api-key hits without a live credential. (evidence sha256 `e8d0be44653fd6eda660549b924451c5ab50519f58a526c7fccd9b458ce3db1e`)
- `NREA-JAR-002` `gradle/wrapper/gradle-wrapper.jar` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `f6c390606e059ac404ec499f451964286b718520564f2fe066312d2ec7cc4970`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `d4e0986b23526300393965e6424365b49ab3f6be7c94de6ba0d39fa5d8ef9e22`)

### `love2d`

- `NREA-SRC-001` `src/common/Color.h` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `78ecd6c91948da22dc9e4057c64bb46ad3e29b2160cfa0419b556880cb00017c`)
- `NREA-EXT-GITLEAKS` `src/libraries/vulkanheaders/vulkan_extension_inspection.hpp` — possible-fp: External Gitleaks adapter match on a public source file; sampled cases included generic-api-key hits without a live credential. (evidence sha256 `ed8851c78c6f229579380132fc4348ddbe26357166d92d24eae46b919368ebfd`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `17832de8ba1664a55a409e1931d035a2d33053334e99be3491643c0b3730cfb4`)
- `NREA-SRC-001` `src/common/Data.cpp` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `c96aeb22372e416df4c813314481e7e90838b3f4b666e0f0d08748dbae05271f`)

### `playcanvas`

- `NREA-SRC-001` `examples/src/app/categories.mjs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `4d3717877b3a296b28166c4c8a3c65b7c3ead4f71ffbdf0d770d00e2386bc2fc`)
- `NREA-DOC-001` `src/scene/shader-lib/glsl/chunks/internal/frag/cookie-blit-2d.js` — possible-fp: Internal-doc rule matched a source file path; sampled Godot Android Java sources were ordinary code, not writeups. (evidence sha256 `d9c6f0dc119713facc6cf06b895a456be94330d092591c9dd177bfa5958c9cd2`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `4fa7114e5430fab26794834c4b34d053134d961d67d39e05ccb632a07d4f6ee9`)
- `NREA-SRC-001` `examples/src/app/components/CategoryPanel.mjs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `bd96a9bdf32226b02fc388d4069eab1fa5c118dd2d09d5fa7510a06384c6f8bd`)

### `babylonjs`

- `NREA-SRC-001` `packages/dev/addons/src/atmosphere/atmosphere.ts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `3c84945464743e4ddae07fc5b3105f8515e8aa3ba529247852edf54169de4875`)
- `NREA-EXT-GITLEAKS` `packages/dev/sharedUiComponents/src/fluent/primitives/accordion.contexts.tsx` — possible-fp: External Gitleaks adapter match on a public source file; sampled cases included generic-api-key hits without a live credential. (evidence sha256 `ef76d382ea508fd97d62f2551e9c28a65a3b44f5c66f266e0ce457476a680742`)
- `NREA-CFG-001` `packages/public/@babylonjs/viewer/assets/photoStudio.env` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `44bfa95fcdbdc6f8656824f060a273153b7e8ee357583592345ed06a4d406274`)
- `NREA-MAP-001` `packages/tools/babylonServer/public/uiControls/babylon.uiControls.max.js.map` — tp: Source map artifact is present at the reported path. (evidence sha256 `ee829062b2e8994675e01c94f43701fb1b571bc7ce5bfd9fcc9307ca6573f4ce`)

### `doom`

- `NREA-SRC-001` `ipx/DOOMNET.C` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `c9b0124b895411ee5cd1dd24fd6ffb5677cdf9e1ead3ee80a4c842c419259750`)
- `NREA-SRC-001` `ipx/DOOMNET.H` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `74b420994f5844f898c85ab91d9066554aa537743259a8e0272bd8fa6d79b4bf`)
- `NREA-SRC-001` `ipx/IPXNET.C` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `cfadee8bcb36cf3a120825967a42a9a9b94c8604e4590148c48046e5537d9cd7`)
- `NREA-SRC-001` `ipx/IPXNET.H` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `ae4c1823dcfdee5c378fe7c306ba56be1a28b00ec986823c4f743e82d8993941`)

### `chocolate-doom`

- `NREA-SRC-001` `opl/examples/droplay.c` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `2af8f47bec0401aa2c548834f85aea9853f6fb6b657df35790d151b7982a58b8`)
- `NREA-META-001` `.devcontainer/.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `0152bfe0e9550b32ca2e96207054366c589c2b48b9fb24446a032e765e7aa8c8`)
- `NREA-SRC-001` `opl/ioperm_sys.c` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `65447f0da34ae0f9675783d4ff79e7faef9431d0cfe32ab9f27bbc52e5fb15d1`)
- `NREA-SRC-001` `opl/ioperm_sys.h` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `312e9452ff454d71082c3f17326e5389bf3627298ff3b6d97efe7521ba7c9188`)

### `libgdx`

- `NREA-SRC-001` `backends/gdx-backend-android/src/com/badlogic/gdx/backends/android/APKExpansionSupport.java` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `858e385809baeaa140d63695eebf643fe7c0e5ea15ea255d40d5247d0dc112ab`)
- `NREA-EXT-GITLEAKS` `extensions/gdx-tools/assets/defaultTemplate.pfx` — possible-fp: External Gitleaks adapter match on a public source file; sampled cases included generic-api-key hits without a live credential. (evidence sha256 `9c83c8dbc61b81411a95e4ce0bdb935fa7ae15142efe05504cb94113176a3574`)
- `NREA-JAR-002` `gradle/wrapper/gradle-wrapper.jar` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `449d873a013ce2fd7af5c01831d178731bfc2069fac6b0414b55bf9d4ae1deee`)
- `NREA-JAR-004` `gradle/wrapper/gradle-wrapper.jar!org/gradle/internal/file/PathTraversalChecker.class` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `8031a5b9165ec168f3f8fcbf2fabf2893213deca2729ec38014f4ac4fa14ef1c`)

### `melonjs`

- `NREA-SRC-001` `packages/capacitor-plugin/scripts/build.ts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `61e8fe3189507e8d7d3a65aed5a0a4b570ff64609fa62b59fb0d900b1d42f927`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `6e036cfed641a8e49a9c848859d75ca2ba5f2650a4112b8f6ae4fd207216c52c`)
- `NREA-SRC-001` `packages/capacitor-plugin/scripts/clean.ts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `e5b81e0a30e4877f7d3af5e76873ae45d4065cf0856aca5dbd040cc2a05f54ed`)
- `NREA-SRC-001` `packages/capacitor-plugin/src/back-event.ts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `f68ce224c4117dd17a5db6e49a05dbd2414d281bb418fc793747e59827ecaa12`)

### `sfml`

- `NREA-EXT-GITLEAKS` `examples/sockets/TCP.cpp` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `eb5698251f88a3cb63ca5576edad9d56cc6fb26b2d5235a6ccba7f50247bce19`)
- `NREA-SEC-001` `examples/sockets/TCP.cpp` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `d2b49b7b1c2ecb4c0ab410b0f9819cc9a3e7195cebe1667c53507aef6bf8b996`)
- `NREA-SRC-001` `doc/mainpage.hpp` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `771c564e65f498e81c55d804c8cffbaee5f3b6051ffa6352c3fd1468b421838e`)
- `NREA-JAR-002` `examples/android/gradle/wrapper/gradle-wrapper.jar` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `29aa1a181088832eccabc6e26d9813eec45fd3fa7c637680de14dd468e7a9bcb`)

### `electron-fiddle`

- `NREA-SEC-004` `.yarn/releases/yarn-4.10.3.cjs` — needs-review: Secret-rule hit; evidence redacted. Review whether this is live credential material or a detector match. (evidence sha256 `7dc4e2dac998980eb3b003b5bd3cd5c85e9c591a715fa2457f85322525a64b4a`)
- `NREA-SRC-001` `packages/app/e2e/cli.e2e.ts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `b1f5d1f09e8fc6ad18031841f3b95e912e99d944024795b4c5ac5897bee3978d`)
- `NREA-EXT-GITLEAKS` `packages/app/src/main/modules/npm-client.ts` — possible-fp: External Gitleaks adapter match on a public source file; sampled cases included generic-api-key hits without a live credential. (evidence sha256 `dcc183c2a212777c73322a4831eb827faf3a6201f33d946ecaec20400e3eaa48`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `a66ce1af73da5a4679b62aed3241a009cfdeca11f030793b1998c641da81299e`)

### `tauri`

- `NREA-EXT-GITLEAKS` `crates/tauri-macos-sign/tests/fixtures/bundle.pem` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `8cf42b4ea217d3f26a438b5acc571fcf15659bc12d5baeb96830a0aba3fdc4e7`)
- `NREA-SEC-001` `crates/tauri-macos-sign/tests/fixtures/bundle.pem` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `3c64fb1b537d902bb30433a3f1817d83453853367033fc78057a49fe13530792`)
- `NREA-SRC-001` `bench/src/build_benchmark_jsons.rs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `f2a7914ff59e45a601411290cea16d0638ad0496ac7652437e692469cab58850`)
- `NREA-NATIVE-002` `crates/tauri-bundler/src/bundle/windows/vswhere.exe` — tp-or-debug-posture: Native/debug artifact or posture finding on a public source or vendor tree. (evidence sha256 `ab02ed730ed9c98e9434d82c8294df3e3762c394e8f440ce3dae9cbc4d1ac7c5`)

### `marktext`

- `NREA-SRC-001` `packages/desktop/electron.vite.config.ts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `39aa43c88a64233fc1cf16c82ec84dc7b882294f9da2a60a2a609e43f871c340`)
- `NREA-DBG-002` `packages/desktop/package.json` — tp-or-debug-posture: Native/debug artifact or posture finding on a public source or vendor tree. (evidence sha256 `ac2c1ebdf01643e3ee9897e47a946bed520db2a85041d624d036b235b1d1b865`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `dde65a095f1d43e6b7d400d6d76d948a59ac193f31e5457ae603b6edf74ff1bc`)
- `NREA-ARCH-001` `AGENTS.md` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `7a787f5447175d77bfd411ecc12ad4a0b3b0e1aac91878a744f2cb0401a3ae94`)

### `zettlr`

- `NREA-SRC-001` `scripts/assets/nightly-index.php` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `feea039f199349410e4ce8b9fc22fc0e2750a2b7ea48fe0db87e1502dfaf0267`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `835bc284140765d4dd0efe0b04e7dedfe8760443e75b70f33c30d9eb62cefb82`)
- `NREA-ARCH-001` `electron-builder.yml` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `7a787f5447175d77bfd411ecc12ad4a0b3b0e1aac91878a744f2cb0401a3ae94`)
- `NREA-SRC-001` `source/app/app-service-container.ts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `ca8cddc36f978076463e8798a99c6100452692a0bd057c7a5d9eea2b57726c0a`)

### `keepassxc`

- `NREA-EXT-GITLEAKS` `src/core/EntryAttributes.cpp` — possible-fp: External Gitleaks adapter match on a public source file; sampled cases included generic-api-key hits without a live credential. (evidence sha256 `a616dd499ac342842b2040ab621eccd302649b6c97928d78ab9e600c4953df1a`)
- `NREA-SEC-001` `tests/TestOpenSSHKey.cpp` — tp-test-fixture: Spot-checked: KeePassXC unit test source embeds OpenSSH key fixture material. (evidence sha256 `7c6fd056b3a90a7480af67fb4f483c1724b40720288470f25f13dffdd5a7bd22`)
- `NREA-SRC-001` `cmake/compiler-checks/macos/control_biometry_support.mm` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `ca530c5689b78cfb4651fbddf90fd76843668779dc733aa84d14108b9c8dd6fb`)
- `NREA-SEC-004` `tests/TestSharing.cpp` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `35af035480e6da3b74fbb5bbad78bdf9f7d3ae05b181a6df1f587646f9eda2b1`)

### `drawio`

- `NREA-JAR-001` `etc/build/compiler.jar!OSGI-OPT/src/org/kohsuke/args4j/Argument.java` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `ef7ee77f4042fcef33208c234d67b9133067a771efce805cfe264c29b92ac705`)
- `NREA-SRC-001` `etc/i18n/check-translations.py` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `3449d5c286dfaab95221007ab51038489558c584a1ca2b4dd830a0a040a64924`)
- `NREA-EXT-GITLEAKS` `src/main/webapp/js/app.min.js` — possible-fp: External Gitleaks adapter match on a public source file; sampled cases included generic-api-key hits without a live credential. (evidence sha256 `8b7815625fe91b5957c3bbfed50d4462bb9235eb94cffa9235fe34cb8bb2841f`)
- `NREA-SEC-004` `src/main/webapp/js/app.min.js` — needs-review: Secret-rule hit; evidence redacted. Review whether this is live credential material or a detector match. (evidence sha256 `57028c7388eb93aa4ade9e7db3808c8f16f6f450d9a912397fd31b6749c9d07c`)

### `obs-studio`

- `NREA-SRC-001` `.github/scripts/utils.py/check-jsonschema.py` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `9c402fba8f4d5f09fa81a9c85820b049c0e9624f37aef628367620c6a0e69cd7`)
- `NREA-ASSET-001` `deps/w32-pthreads/private.c` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `f056c7fc3d848e84a96655d5fd6637dd8de2f7d15a717a46af91eac81626235b`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `3f910190065cca4bb372c498ce8f7343df8ee12b4d51c9b860697487eebdef3e`)
- `NREA-ARCH-001` `plugins/mac-virtualcam/src/camera-extension/CMakeLists.txt` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `7a787f5447175d77bfd411ecc12ad4a0b3b0e1aac91878a744f2cb0401a3ae94`)

### `audacity`

- `NREA-SRC-001` `au3/crashreporter/CrashReportApp.cpp` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `d74217887594da95b7bdef18fa1e831e0bc6447b44f22e24aa59565cdc556d69`)
- `NREA-DOC-001` `au3/libraries/au3-breakpad-configurer/internal/unix/CrashReportContext.cpp` — possible-fp: Internal-doc rule matched a source file path; sampled Godot Android Java sources were ordinary code, not writeups. (evidence sha256 `015a7145c4330125c2539670b04a7989827719f9f5dba5ead74f6d0f62efab2f`)
- `NREA-ASSET-001` `au3/libraries/au3-wx-wrappers/FileDialog/gtk/FileDialogPrivate.cpp` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `5bbff611b546e512f3e96e27d4bced888e92b5fecd4e89248071e50b1de3f85f`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `e689851b4e11b9f1559dbadcb4591b89b97e2ba209a1a2b9b852ef0fc51b781f`)

### `notepad-plus-plus`

- `NREA-NATIVE-002` `PowerEditor/Test/UrlDetection/plugins/LuaScript/Lua.dll` — tp-or-debug-posture: Native/debug artifact or posture finding on a public source or vendor tree. (evidence sha256 `ed0073e95ba9863612cca59a57d678cefc427db62fe8e4778d71c38fa40c897a`)
- `NREA-SRC-001` `PowerEditor/Test/xmlValidator/validator_xml.py` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `c883af130c0ae02bb5b66049fdde30208b23357462d5c42713b34f4bc0c144c4`)
- `NREA-ASSET-001` `PowerEditor/src/WinControls/ReadDirectoryChanges/ReadDirectoryChangesPrivate.cpp` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `19a21ba9d800097d143922dea8b1749e7111292b68c4b5cbf75fbdc95c6ebed4`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `10e105a764aeb26aa10401bcc772ff077f665f457aff8e6ab74db91ff592dd7c`)

### `express`

- `NREA-META-001` `.gitignore` — noisy-metadata: Spot-checked: Express scan reported only integrity-missing and .gitignore metadata; no shipped source findings. (evidence sha256 `b92597381948a4f8fa3575382e641ac414706f13f83d84074636b480cd8bc5fa`)
- `NREA-INT-001` `.` — expected-info: Third-party source trees do not ship an NREA integrity manifest. (evidence sha256 `ded55724347aeb8bc48eac24a6285b2726caecca66cea862b614a091754968d0`)

### `nextjs`

- `NREA-EXT-GITLEAKS` `docs/01-app/02-guides/environment-variables.mdx` — documentation-example: Secret-rule match on public documentation; treat as an example unless a live credential is confirmed. (evidence sha256 `7690809bb7f0d53aa9ff09f15d5fd2b411ca63deb929e99601685e1fc8475d9c`)
- `NREA-SEC-001` `test/development/experimental-https-server/certificates/localhost-key.pem` — tp-test-fixture: Spot-checked: Next.js HTTPS development test certificate key is present under test/. (evidence sha256 `3c64fb1b537d902bb30433a3f1817d83453853367033fc78057a49fe13530792`)
- `NREA-SRC-001` `.agents/skills/docs-diagrams/scripts/measure.py` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `e2e91940062228301199eeada259d276bedace6dcefc73512b4aaf12c04f798a`)
- `NREA-CFG-001` `bench/vercel/.env.dev` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `0ea4bdbe28af5b6143ebec1f55eda732627f5e0907786cad5b1a316339828a54`)

### `react`

- `NREA-SRC-001` `compiler/apps/playground/__tests__/e2e/page.spec.ts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `f27ccf04aa2d3c0004f3a709e43d46be32fa8804f8e733fa2cfcb2667e48e70c`)
- `NREA-EXT-GITLEAKS` `compiler/packages/react-mcp-server/src/utils/algolia.ts` — possible-fp: External Gitleaks adapter match on a public source file; sampled cases included generic-api-key hits without a live credential. (evidence sha256 `ebf40508a82f195e97f7dc7c1563614f1a5887ec09a298e0299fd1889bca4812`)
- `NREA-SEC-004` `compiler/packages/react-mcp-server/src/utils/algolia.ts` — needs-review: Secret-rule hit; evidence redacted. Review whether this is live credential material or a detector match. (evidence sha256 `470ad6ddd34e3682500370715949ff55e083b09e60feba84401c78b0549b1233`)
- `NREA-CFG-001` `fixtures/fiber-debugger/.env` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `442feb2d14ec45b51035bde14f8d4d2e83de9d9503e8060fd61684418d75996c`)

### `vue`

- `NREA-SRC-001` `packages-private/dts-built-test/src/index.ts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `ba750259ae1634d5e44970089b99386aae713f81a39969babca40cfeb4178ab6`)
- `NREA-EXT-GITLEAKS` `packages/runtime-core/__tests__/apiInject.spec.ts` — possible-fp: External Gitleaks adapter match on a public source file; sampled cases included generic-api-key hits without a live credential. (evidence sha256 `89ea6f46fdbe2098f3ab9d22548fc40224b46492ed6e9ae426409186489bbb98`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `135b024acc87760710c762f6954154a9b64cda94c4286919a81da190e3aa3089`)
- `NREA-SRC-001` `packages-private/dts-test/appDirective.test-d.ts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `28ce3cd431eb7b3af5ebfd6f1ad239beaee0ccaa92841f4e97e5f6ef0d73ccd8`)

### `svelte`

- `NREA-SRC-001` `benchmarking/benchmarks/ssr/wrapper/App.svelte` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `4466c67eaf9e8dd0607371cac1a42ccc3829497b791a036caa94e4f8634a2c23`)
- `NREA-ASSET-001` `.changeset/private-field-writes.md` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `614193106bf0b7f8c2b2a360d41cff11a75e3dfa5d9c349a86d674eb62b809bf`)
- `NREA-DBG-002` `package.json` — tp-or-debug-posture: Native/debug artifact or posture finding on a public source or vendor tree. (evidence sha256 `ac2c1ebdf01643e3ee9897e47a946bed520db2a85041d624d036b235b1d1b865`)
- `NREA-DOC-001` `packages/svelte/src/internal/client/constants.js` — possible-fp: Internal-doc rule matched a source file path; sampled Godot Android Java sources were ordinary code, not writeups. (evidence sha256 `12d87c42ba0b1c2accbdfcfa7f6affb17bdc7afe17e6e4eecbb1290d519b2d31`)

### `nestjs`

- `NREA-EXT-GITLEAKS` `integration/microservices/src/tcp-tls/privkey.pem` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `8cf42b4ea217d3f26a438b5acc571fcf15659bc12d5baeb96830a0aba3fdc4e7`)
- `NREA-SEC-001` `integration/microservices/src/tcp-tls/privkey.pem` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `3c64fb1b537d902bb30433a3f1817d83453853367033fc78057a49fe13530792`)
- `NREA-SRC-001` `integration/_support/listen-on-loopback.ts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `82e2f9f8b828ed39a7fd86c7bc5682d21277e189ecd08ca185871b1c7a43d9a9`)
- `NREA-SEC-004` `integration/hello-world/e2e/standard-schema-serializer.spec.ts` — needs-review: Secret-rule hit; evidence redacted. Review whether this is live credential material or a detector match. (evidence sha256 `45d7e27e50b8a84e2f154ac77edeb8fe5fd9ef1bf176e3fac278e5b5c4adaaff`)

### `vite`

- `NREA-SRC-001` `docs/.vitepress/buildEnd.config.ts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `b0e68e8df42a6a426fa2b4a3ceb0f4cfff691d1a4d5336caf3d9a63a34a92f0e`)
- `NREA-CFG-001` `packages/vite/src/node/__tests__/env/.env` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `680308df989cbe641b73c3ef8d8fe560737d2e88e81ccad726f6bd183d8faf66`)
- `NREA-MAP-001` `packages/vite/src/node/ssr/__tests__/fixtures/bundled-with-sourcemaps/bundle.js.map` — tp: Source map artifact is present at the reported path. (evidence sha256 `1a85933244eb1708b6f2fc714afc2fb77fac36f946c35a2d45f4f8b4a9402426`)
- `NREA-MAP-002` `packages/vite/src/node/ssr/runtime/__tests__/fixtures/pre-source-mapped-file.js` — tp: Source map artifact is present at the reported path. (evidence sha256 `26d38fee6dd20ded20c3c1adcc60408fba235fde5261ae1910d508b39cd53256`)

### `webpack`

- `NREA-EXT-GITLEAKS` `test/hotCases/lazy-compilation/https/key.pem` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `8cf42b4ea217d3f26a438b5acc571fcf15659bc12d5baeb96830a0aba3fdc4e7`)
- `NREA-SEC-001` `test/hotCases/lazy-compilation/https/key.pem` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `3c64fb1b537d902bb30433a3f1817d83453853367033fc78057a49fe13530792`)
- `NREA-SRC-001` `assembly/hash/md4.asm.ts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `aa5ff1a8ad4149bdbe999b11a085831696f526eb2595e23ec28f5f232eb821d5`)
- `NREA-CFG-001` `examples/dotenv/.env` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `eeefc07f31e051d6a64d943b0ab5397fc24f892b1150a1eb3aabe380d4e06a50`)

### `django`

- `NREA-SRC-001` `django/__init__.py` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `d54098572dddd5d97e9078bf336b2f834d95bc03d173d7fa1d8d517aaaa81bc4`)
- `NREA-EXT-GITLEAKS` `docs/topics/i18n/timezones.txt` — documentation-example: Secret-rule match on public documentation; treat as an example unless a live credential is confirmed. (evidence sha256 `85d52f937e2458c91428bf844671ea38f68edd2255ba6e4e0cf75386096e1fc6`)
- `NREA-SEC-004` `tests/auth_tests/test_middleware.py` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `aa98da6c99d84c1db921bfb565faf1c2e2edba0aef26966416e1a9872ecabf5a`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `2152fc13f347e4301ea27143cd2fc49830010bcf041413f925d8a0a6777e13f9`)

### `flask`

- `NREA-SRC-001` `docs/conf.py` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `1f658ce7bb0504c5cdbf1904beaa73c3badd4625fbcbdc7681e84ec6addc34b0`)
- `NREA-EXT-GITLEAKS` `docs/config.rst` — documentation-example: Secret-rule match on public documentation; treat as an example unless a live credential is confirmed. (evidence sha256 `50d0342e83463b6dd40429ded16f14f6a9960cf8fcfb31a37b44b0c9829beabd`)
- `NREA-CFG-001` `tests/test_apps/.env` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `ddaf77b649fe7cb327b4292c06c3f102748888d7fc0eda6471575352bdaf672b`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `bd4398ca577ae415aacea2ce2b1002f76bd9de4e89fff8031d2bf05819646887`)

### `fastapi`

- `NREA-EXT-GITLEAKS` `docs/de/docs/tutorial/security/oauth2-jwt.md` — documentation-example: Spot-checked: FastAPI tutorial docs include example JWT strings; this is documentation, not a live service credential. (evidence sha256 `fc13c21b517316d46b08474ab1e64cf983ffb2f43234b16d20fab30b8034b40c`)
- `NREA-SEC-005` `docs/de/docs/tutorial/security/oauth2-jwt.md` — documentation-example: Spot-checked: FastAPI tutorial docs include example JWT strings; this is documentation, not a live service credential. (evidence sha256 `7900ac38fa8e2386fb39eb4b057b5b7a199ea8c5dee3329d632937bf277ac47c`)
- `NREA-SRC-001` `docs_src/additional_responses/__init__.py` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `f90e496342bc4bc2bdfb83e14eb4084d7a75121f2e52379aba6299e423881edc`)
- `NREA-SEC-004` `tests/test_filter_pydantic_sub_model_pv2.py` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `aa98da6c99d84c1db921bfb565faf1c2e2edba0aef26966416e1a9872ecabf5a`)

### `gin`

- `NREA-EXT-GITLEAKS` `testdata/certificate/key.pem` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `8cf42b4ea217d3f26a438b5acc571fcf15659bc12d5baeb96830a0aba3fdc4e7`)
- `NREA-SEC-001` `testdata/certificate/key.pem` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `449bf3178d8de1a182c350291f72f6ab3f10865e06cd8bb041727eb335286b9c`)
- `NREA-SRC-001` `auth.go` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `39d4b4d4990f7554bf00a9633359a321920c02be0f3593d74bb054847e1dff87`)
- `NREA-DOC-001` `internal/bytesconv/bytesconv.go` — possible-fp: Internal-doc rule matched a source file path; sampled Godot Android Java sources were ordinary code, not writeups. (evidence sha256 `8cf65f5740a5f5599c331672358e89d956673494168e313832342d428e6034a4`)

### `fiber`

- `NREA-EXT-GITLEAKS` `.github/testdata/ssl.key` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `8cf42b4ea217d3f26a438b5acc571fcf15659bc12d5baeb96830a0aba3fdc4e7`)
- `NREA-SEC-001` `.github/testdata/ssl.key` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `3c64fb1b537d902bb30433a3f1817d83453853367033fc78057a49fe13530792`)
- `NREA-SRC-001` `adapter.go` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `716adee58f01a355199ad61875f1f8e573bcb07e745f2bd9702a21f2d1b09f8c`)
- `NREA-SEC-004` `docs/guide/extractors.md` — documentation-example: Secret-rule match on public documentation; treat as an example unless a live credential is confirmed. (evidence sha256 `396d7876cf7a0be0a1a770168a74566b3145feb40167bc0ca3fa1b9db8d8435e`)

### `fastify`

- `NREA-SRC-001` `examples/typescript-server.ts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `bf50ead5670db52383e9cf266fc4ef2b9ba40a3143737dee4ef6bcd07d32d624`)
- `NREA-SEC-004` `test/schema-serialization.test.js` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `45d7e27e50b8a84e2f154ac77edeb8fe5fd9ef1bf176e3fac278e5b5c4adaaff`)
- `NREA-EXT-GITLEAKS` `test/upgrade.test.js` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `339fb409e42a420aa0793f0bbf5f08e7be3b5f8f0ed458ce12bd8e87a101ddc3`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `59238ab3838a85e645e958d6b06d949a07e2a28a6962f3c3f95f86de454209b3`)

### `requests`

- `NREA-EXT-GITLEAKS` `tests/certs/expired/ca/ca-private.key` — tp-test-fixture: Spot-checked: Requests ships an expired CA private key under tests/certs for TLS fixture coverage. (evidence sha256 `8cf42b4ea217d3f26a438b5acc571fcf15659bc12d5baeb96830a0aba3fdc4e7`)
- `NREA-SEC-001` `tests/certs/expired/ca/ca-private.key` — tp-test-fixture: Spot-checked: Requests ships an expired CA private key under tests/certs for TLS fixture coverage. (evidence sha256 `3c64fb1b537d902bb30433a3f1817d83453853367033fc78057a49fe13530792`)
- `NREA-SRC-001` `docs/_themes/flask_theme_support.py` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `f45bfb44f65fabceff5581428abd5a624aea8083af9e430b8bd3ca6df1a563e0`)
- `NREA-ASSET-001` `tests/certs/expired/ca/ca-private.key` — tp-test-fixture: Spot-checked: Requests ships an expired CA private key under tests/certs for TLS fixture coverage. (evidence sha256 `a67ff8ea77adcf7f39c5b4ce6acf2694a8523b706d1a95d15704dcaff94294ed`)

### `click`

- `NREA-SRC-001` `docs/conf.py` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `9006c26c73e3db5e628cdd10526a0f918b7119c655b1cedea51f3f6e0b8e400c`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `da29510534c9362851f937c2b27cbbf3e2184101744096a32d3e55827e38e46f`)
- `NREA-SRC-001` `examples/aliases/aliases.py` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `71441f2a5154dc783bf27529126f3c4c16de257e9640a4220982da93db63e23c`)
- `NREA-SRC-001` `examples/colors/colors.py` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `b05e225c65e31651169916aa0d19bdd94fffc79ac59ab642a7611e989f4b7330`)

### `httpie`

- `NREA-EXT-GITLEAKS` `tests/client_certs/client.key` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `8cf42b4ea217d3f26a438b5acc571fcf15659bc12d5baeb96830a0aba3fdc4e7`)
- `NREA-SEC-001` `tests/client_certs/client.key` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `449bf3178d8de1a182c350291f72f6ab3f10865e06cd8bb041727eb335286b9c`)
- `NREA-SRC-001` `docs/contributors/fetch.py` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `8d5b142b6defd08e5a88cf6af57b7dcba856339ce3e0c5a5ef8eaa674874de0e`)
- `NREA-DOC-001` `httpie/internal/__build_channel__.py` — possible-fp: Internal-doc rule matched a source file path; sampled Godot Android Java sources were ordinary code, not writeups. (evidence sha256 `2ca6316f2088dd8aa585d3a7dd5b77013af7a87a7467ee7deb129ed039186f97`)

### `ripgrep`

- `NREA-SRC-001` `build.rs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `1b74ce825fd38d4520ac57185bac2db130213e6744ea65f0b5b4b3eb1f0dc773`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `70d61eccf4f91ad96a538f63602f2806991a21295409be929283be058226e7a3`)
- `NREA-SRC-001` `crates/cli/src/decompress.rs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `e38100baa06ae49c0e15e99f50a7dfc966de55ff03f0c8fb060dae85fba6b091`)
- `NREA-SRC-001` `crates/cli/src/escape.rs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `a8cbcfb33810c6e141253897026c4d3b27db54a356362e663f45a994142be7cb`)

### `fd`

- `NREA-SRC-001` `src/cli.rs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `1766049d7b1a0ea5a7e16441072f2268315552b6aeeb2b3d09d30bab3917b0b3`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `04b478d9e7c35044510c753930214a57073dc5b8969511f05003bbbc7997cca7`)
- `NREA-SRC-001` `src/config.rs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `f1fac90b2bddb41825ec2b36164d19727ab804a9f9e671dd312393ee1f2c480e`)
- `NREA-SRC-001` `src/dir_entry.rs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `16fc09aaac39809d4c97352a6610b6f5696903df26c673ef345db6d8798e988f`)

### `bat`

- `NREA-CFG-001` `.envrc` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `5cbe998b8d74e0e601d2f206665065280b3aa217a6e6868a8abe14c100a87639`)
- `NREA-SRC-001` `assets/theme_preview.rs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `081184befcdc81f2c167924eda6a30a8ad0be2e8b184ccef00c13cf9885cd14f`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `08236b87c4af89771bc11de8f4b6d2e331b5b92e5c319b54b3745a3bbb8591bc`)
- `NREA-SRC-001` `build/application.rs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `8a1acb0f375070b29b61b83469ec65ab915ee934a4cfca61c7c126928c7cda27`)

### `clap`

- `NREA-SRC-001` `.github/workflows/release-notes.py` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `6dd1eb0ffa89571c5b9e7deda7762aad37093af906e9bac3d05a0c9e7ff8c9eb`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `edd5cc97d88116865948e6f8797852a19fed9bbc1c7c071793871a2243af59b2`)
- `NREA-SRC-001` `clap_bench/benches/complex.rs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `0999a899c72881552a3c460453e32e24a1f811ea2686dd88b8f74d9c6e726c76`)
- `NREA-SRC-001` `clap_bench/benches/empty.rs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `e8cea1b04c09a3d315c556a8dc2d03d50c5c4ee54fbea532b038c6eddc9e16a6`)

### `tokio`

- `NREA-SRC-001` `benches/copy.rs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `fdbf369c7ec2e86eb04301c2f303a63e613ea866e9767c4ae03cc374f760611b`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `2a2104328e0bfccc99fb36c0d3c7ced3896ae1c267df4a6673c30067779a2693`)
- `NREA-SRC-001` `benches/fs.rs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `4032ebc817eb7fa2730d462417604fe97bf4b20b18a1773969d725db843cb926`)
- `NREA-SRC-001` `benches/net_accept.rs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `f531041aaac07d603efdeb5e86673d1ac1ad125497620d04c3112bc6e2694280`)

### `helix`

- `NREA-CFG-001` `.envrc` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `687f7e8188dae3904fbe1bf9147e572b3193e871f9ff05163a9acbaea9e3ea3a`)
- `NREA-SRC-001` `helix-core/src/auto_pairs.rs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `25cd8497e51ff053983f14cf49de1565490b21fd5f40824c83e8ed76a1af64b5`)
- `NREA-EXT-GITLEAKS` `languages.toml` — possible-fp: Spot-checked: Gitleaks sourcegraph-access-token matched helix languages.toml line 1022, which is a grammar git source entry. (evidence sha256 `e08dc5bd9ac05e3bd7edbc12fe5179eb68e7adcd70efc0c2a7fc2c5689549376`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `6c85e508d28e23f60b5a2a704edbc6419af69e02e3f148dadb71927fe64bebcd`)

### `fzf`

- `NREA-SRC-001` `main.go` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `6d7c15b57baa75c07a434d90c10037052e4f40c856a6974edd9c50d3e92b38ae`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `0ab3da46533ed3f5333a9ee7b3692126eb7d63b06c1112231372f2ab0e67e469`)
- `NREA-SRC-001` `src/actiontype_string.go` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `9a58f27742c1acf11bf7307b9fd0f3cc1265711ff8febc19222f3b1ef431a2fe`)
- `NREA-SRC-001` `src/algo/algo.go` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `5e62c017224d5fd930b6d871468c83ef781582f579c145422bdb16c298dfb0c7`)

### `gh-cli`

- `NREA-SRC-001` `.github/codeql/queries/examples/UnsanitizedResponseToTerminalBad.go` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `0111be9f7a521f8f82cb935be2187f7cca00651387a1ba0a52e6cce8b7d91f6a`)
- `NREA-EXT-GITLEAKS` `.github/workflows/scripts/spam-detection/eval-prompts.yml` — possible-fp: External Gitleaks adapter match on a public source file; sampled cases included generic-api-key hits without a live credential. (evidence sha256 `0c7b746d6465bf2a0c30dd51318086a629c1650841581fb2fb157acecde0de56`)
- `NREA-DOC-001` `.github/skills/cli-exercise/internal/cli-exercise-evidence/SKILL.md` — needs-review: Internal-doc glob match on a public repository; may be a documentation false positive. (evidence sha256 `8b41925380af2054514ae18badd151722365cc341f105b11e012a44d5c408cf5`)
- `NREA-ASSET-001` `acceptance/testdata/repo/repo-delete-private-forks.txtar` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `b964c332ee162b9deabdf59f716b1f41cbbe517ef9bb973dc93e21fc1a252a9e`)

### `lazygit`

- `NREA-SRC-001` `cmd/author_colors_repo/main.go` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `2f93b7f22b110bc33b8662fe1251840a680fbbc5e2df92f62f1b9952827cbeff`)
- `NREA-DOC-001` `vendor/github.com/adrg/xdg/internal/pathutil/pathutil.go` — possible-fp: Internal-doc rule matched a source file path; sampled Godot Android Java sources were ordinary code, not writeups. (evidence sha256 `080b249e4bfcc2f6114836a8d636a24a4514d0d2b407d9db6fbd480f371c1d2e`)
- `NREA-ASSET-001` `vendor/go.yaml.in/yaml/v3/yamlprivateh.go` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `6e5d3a0135fdbec414785d2e1a109a52cd730082290b8ed7bc040d0e4cefed29`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `dc1b434f814ff3eb228fe83999e61d94cf40b43a74ea1a9933e60ec75cc72d3b`)

### `starship`

- `NREA-SRC-001` `build.rs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `44f5032e3f3fd498726f1f4e85b798171736a87dc33fa5d4b914af61baf2bae5`)
- `NREA-EXT-GITLEAKS` `docs/.vitepress/config.mts` — documentation-example: Secret-rule match on public documentation; treat as an example unless a live credential is confirmed. (evidence sha256 `8af5b429a08473a6d60ddd2c1a9c3faaaf4ba33c501d91c79322f9ef81ece61b`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `3b36df069c652bd312d55a29181a44a627a1ca27e782edfee12cabbcb34f9073`)
- `NREA-ARCH-001` `install/macos_packages/readme.md` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `7a787f5447175d77bfd411ecc12ad4a0b3b0e1aac91878a744f2cb0401a3ae94`)

### `gson`

- `NREA-SRC-001` `extras/src/main/java/com/google/gson/extras/examples/rawcollections/RawCollectionsExample.java` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `13a8b3637aa4f5bc0b1eca373df77a9e58c8880148917a821a3cef5941de2166`)
- `NREA-DOC-001` `gson/src/main/java-templates/com/google/gson/internal/GsonBuildConfig.java` — possible-fp: Internal-doc rule matched a source file path; sampled Godot Android Java sources were ordinary code, not writeups. (evidence sha256 `0c8dd1d3886d66fbb6acc332f8ce460e1fd2b92019f37fb338a356c7e4d8bae6`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `8c4de727d05b4153756c575ce11c6354d58122ad4eab8d324d011ce2f9bfbac7`)
- `NREA-SRC-001` `extras/src/main/java/com/google/gson/interceptors/Intercept.java` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `f07159676d6f09f3a1a7e5e8dccabf2a952e5d60e7adb8fe9a0825d7c315834d`)

### `okhttp`

- `NREA-EXT-GITLEAKS` `docs/changelogs/changelog_4x.md` — documentation-example: Secret-rule match on public documentation; treat as an example unless a live credential is confirmed. (evidence sha256 `ccc961dc40af68569aea0e91293ac90110ad21781599a2ab7509d669ea6b933f`)
- `NREA-SEC-001` `okhttp-tls/README.md` — documentation-example: Secret-rule match on public documentation; treat as an example unless a live credential is confirmed. (evidence sha256 `3c64fb1b537d902bb30433a3f1817d83453853367033fc78057a49fe13530792`)
- `NREA-SRC-001` `android-test-app/build.gradle.kts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `da4ac3d7c5f09ae758a1b184229051fc6c7009fccf6550fc892fc6e27c29efce`)
- `NREA-JAR-002` `gradle/wrapper/gradle-wrapper.jar` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `449d873a013ce2fd7af5c01831d178731bfc2069fac6b0414b55bf9d4ae1deee`)

### `spring-petclinic`

- `NREA-SRC-001` `src/main/java/org/springframework/samples/petclinic/PetClinicApplication.java` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `25e1edf8d2164213f02b55ed233ee00a330638da0a50b0d2f18b218869e0d689`)
- `NREA-JAR-002` `gradle/wrapper/gradle-wrapper.jar` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `449d873a013ce2fd7af5c01831d178731bfc2069fac6b0414b55bf9d4ae1deee`)
- `NREA-JAR-004` `gradle/wrapper/gradle-wrapper.jar!org/gradle/internal/file/PathTraversalChecker.class` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `8031a5b9165ec168f3f8fcbf2fabf2893213deca2729ec38014f4ac4fa14ef1c`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `46a2047214a7586b69523055f91b7a1a2cde41a4c544b21ccdc8c1b44eb46456`)

### `powershell`

- `NREA-SRC-001` `docs/host-powershell/sample/MyApp/Program.cs` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `c4efd4858fa80677b020a7d89224a11ea521a3481d559c8336b6156dce19d2d8`)
- `NREA-EXT-GITLEAKS` `src/System.Management.Automation/utils/Telemetry.cs` — possible-fp: External Gitleaks adapter match on a public source file; sampled cases included generic-api-key hits without a live credential. (evidence sha256 `c3a46d48f03000a6f3309f1b886aa361eddd547ad0d601366c3a8a754280a279`)
- `NREA-SEC-004` `test/powershell/Modules/Microsoft.PowerShell.Security/TestData/CatalogTestData/CatalogTestFile2.xml` — tp-test-fixture: Secret-like material is present under a test, fixture, certificate, or example path. (evidence sha256 `35af035480e6da3b74fbb5bbad78bdf9f7d3ae05b181a6df1f587646f9eda2b1`)
- `NREA-CFG-001` `test/tools/WebListener/appsettings.Development.json` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `5c77f502befdabd6074a8d93702bef25b00d2a032468b9444b9324e80b208cdd`)

### `nginx`

- `NREA-SRC-001` `src/core/nginx.c` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `013941ad7f240724f8a93e1348599b6a94fb3fa9f0776c0f4b190719e01cf43f`)
- `NREA-EXT-GITLEAKS` `src/event/quic/ngx_event_quic_protection.c` — possible-fp: External Gitleaks adapter match on a public source file; sampled cases included generic-api-key hits without a live credential. (evidence sha256 `170b19c994630175848900289e00c674888308c56b8e6cb0bcd87d667115ecf8`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `6113c1b3082649d4f6fe785039da0c448b11ea48cc5bbb84e2f2462223f97c33`)
- `NREA-SRC-001` `src/core/nginx.h` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `62049870377b698f9ddbad5dbde785bd46536f1b751aaf4ce0a7965e63863b04`)

### `git`

- `NREA-EXT-GITLEAKS` `t/lib-gpg/keyring.gpg` — possible-fp: External Gitleaks adapter match on a public source file; sampled cases included generic-api-key hits without a live credential. (evidence sha256 `8cf42b4ea217d3f26a438b5acc571fcf15659bc12d5baeb96830a0aba3fdc4e7`)
- `NREA-SRC-001` `abspath.c` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `2d63115a224988b11f36976eb9632668ced5e97ed3843b42a777881d5c0d9396`)
- `NREA-ASSET-001` `contrib/credential/libsecret/git-credential-libsecret.c` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `63d7e49bb074165722c2d870cd42e3548974ac9fdb0a84544aa8f7c21fb90069`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `239581d74f805d59be92f7d92fe2fd3c01f1e3ff845fff7aa3c73588dd7b9f70`)

### `jq`

- `NREA-SRC-001` `docs/build_manpage.py` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `b65b440ad47ca612d729569975c345c9066177a899d58a024204643f123cf32e`)
- `NREA-ASSET-001` `src/jv_private.h` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `ca120f7d629e9c59f19b71d43fb131c29c5359138f5d49ce758ae0f603976b5a`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `0970e4cf20abbb0250c5356d05066bf7b9efee310432cab4f0af118afd9272df`)
- `NREA-SRC-001` `docs/build_mantests.py` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `cc03804eda85d62fb5e4fb82583e216fc003afc2e1cc671741c9a6617c27a3c4`)

### `flutter-samples`

- `NREA-SRC-001` `add_to_app/android_view/android_view/app/src/main/java/dev/flutter/example/androidView/FlutterViewEngine.kt` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `c915fd3534263b7cd2e7a106271978d7408b23a41169913d23b595a60ac0f8a9`)
- `NREA-CFG-001` `animation_gallery/ios/Flutter/ephemeral/flutter_native_integration.env` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `3892c4022946882940d31a96f1b00c25f7431e3b8870ce0d88828370f083ca52`)
- `NREA-JAR-002` `add_to_app/fullscreen/android_fullscreen/gradle/wrapper/gradle-wrapper.jar` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `f6c390606e059ac404ec499f451964286b718520564f2fe066312d2ec7cc4970`)
- `NREA-DOC-001` `pedometer/src/dart-sdk/include/internal/dart_api_dl_impl.h` — needs-review: Internal-doc glob match on a public repository; may be a documentation false positive. (evidence sha256 `66a442e63d14280f78c5d33cf8fc801353364e83e59f0008922e594fb81374a2`)

### `android-architecture-samples`

- `NREA-SRC-001` `app/build.gradle.kts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `3be26ec92f13ebd2ebd35c32d7afb43036a77ac8dc911bce4f4e1112f5439c60`)
- `NREA-JAR-002` `gradle/wrapper/gradle-wrapper.jar` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `b5d14ec8f8fea8be4d0af3c726b53fc0b2b7e4612c900b6cbad53a88c3cefb9d`)
- `NREA-JAR-004` `gradle/wrapper/gradle-wrapper.jar!org/gradle/util/internal/ZipSlip.class` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `a643e804af1ae4f4a2e2f833e7531c8fe0bd1f87e4f7e18fc70a49a37cef602c`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `4f3ab1fde7a535f590b82f6fe148a427e1332190e903584a6d47df58699e5050`)

### `android-sunflower`

- `NREA-SRC-001` `app/build.gradle.kts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `d137f2e0b3a3c850f73ee74e72a2e94ab6b7cfa60ac70482fd9bcb5d330a42bd`)
- `NREA-JAR-002` `gradle/wrapper/gradle-wrapper.jar` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `78e8d3446acd5e31321496d32b9a8b70e2e997fd2cc21ade692c981ff94d00db`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `d30d12c2b286af6003ac9a33aeab87d5ede2a8b44158292f8c179983a2c04e8b`)
- `NREA-SRC-001` `app/src/androidTest/java/com/google/samples/apps/sunflower/GardenActivityTest.kt` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `9c927f8b131ed039bf4bcf67a1a346971edeec881ed63767a564cac9b696a6a9`)

### `android-compose-samples`

- `NREA-SRC-001` `JetLagged/app/build.gradle.kts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `f0f9ae4d420196b0a0261fc67f89ad4fe0a1b7352e74ddda575b9936afd86caa`)
- `NREA-JAR-002` `JetLagged/gradle/wrapper/gradle-wrapper.jar` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `eeea8c7c8e40b6d3b3c849ce74f4132a29fd9f0bb21a1be04e57c943b6257baa`)
- `NREA-JAR-004` `JetLagged/gradle/wrapper/gradle-wrapper.jar!org/gradle/internal/file/PathTraversalChecker.class` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `8824aa38b75200855cb1ccb1481e4a9c47fb5b0d31fdd813d3bee975e32398d9`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `ecdd1566390e8251abe669f98cff352463ffba9812b4cd54e2523af1567dcccc`)

### `nowinandroid`

- `NREA-SRC-001` `app-nia-catalog/build.gradle.kts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `1b8d4b75d44870bb1df367bf0941d17f8ab918b564ba26272a1774d976d31b01`)
- `NREA-EXT-GITLEAKS` `core/network/src/main/assets/topics.json` — possible-fp: External Gitleaks adapter match on a public source file; sampled cases included generic-api-key hits without a live credential. (evidence sha256 `6f70b8de111961fe31378b2c2c90cc2b0aecab788fb82c6ec2a21a92f565d1fd`)
- `NREA-JAR-002` `gradle/wrapper/gradle-wrapper.jar` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `c986c2022663bb9378ccd6fb6a3b3e3f34350ac083ff89399658c6fde8138e66`)
- `NREA-JAR-004` `gradle/wrapper/gradle-wrapper.jar!org/gradle/internal/file/PathTraversalChecker.class` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `8031a5b9165ec168f3f8fcbf2fabf2893213deca2729ec38014f4ac4fa14ef1c`)

### `ionic-framework`

- `NREA-SRC-001` `core/playwright.config.ts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `84faaca7a82c2a6997dce51d79a35b8b303ae0015cf9949f18bb8460b2d594a7`)
- `NREA-JAR-002` `packages/react-router/test/base/android/gradle/wrapper/gradle-wrapper.jar` — needs-review: Sampled finding; path and hashed evidence recorded for review. (evidence sha256 `378aabe52329842160ee9960a4f70f90eb65417cfe763acbe1966e239bd4e405`)
- `NREA-MAP-001` `packages/vue/types/index.d.ts.map` — tp: Source map artifact is present at the reported path. (evidence sha256 `c24eddbb13ca76ccfcec306bc4034928df81e69b58152d783e5a973f243ccb4e`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `cddb51e0e6ce1b1c5ee0211986e0b6de940e76504544e248db7898a5a7958e77`)

### `react-native-paper`

- `NREA-SEC-004` `.yarn/releases/yarn-4.9.1.cjs` — needs-review: Secret-rule hit; evidence redacted. Review whether this is live credential material or a detector match. (evidence sha256 `7dc4e2dac998980eb3b003b5bd3cd5c85e9c591a715fa2457f85322525a64b4a`)
- `NREA-SRC-001` `docs/component-docs.config.ts` — tp-source-tree: Readable source is present in the public source checkout; expected for a source tree scan. (evidence sha256 `5db605c53dbd84f02567cda5a3f34ef7169520fae1f7ba9506ae98662f0afea6`)
- `NREA-MAP-001` `docs/public/1.0/app.bundle.js.map` — tp: Source map artifact is present at the reported path. (evidence sha256 `b897dfb435adb4635418677b916ccf0684b6431a1c042e48aa5880f16de49da1`)
- `NREA-META-001` `.gitignore` — noisy-metadata: Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret. (evidence sha256 `e6e5a67f7577e9bf4748baa997c37e4f66b3b20ab0424879820feace8717cc83`)

## Reproduce

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/real-world-oss/pin.py
python3 benchmarks/real-world-oss/run.py --nrea ./target/release/nrea
```

The runner clones into `/tmp/nrea-real-world-oss` by default and does not
commit third-party source trees.

## Limits

- Source checkouts are not shipped release artifacts.
- Raised scan limits are recorded in `benchmarks/real-world-oss/scan-limits.policy.json`.
- Incomplete scans are reported honestly when the scanner skip-lists an input.
- Secret-looking evidence is redacted before summaries are written.

