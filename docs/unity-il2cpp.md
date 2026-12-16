# Unity IL2CPP build hardening (fixture: `fixtures/unity-demo`)

Status: **verified** (real IL2CPP build, measured). This document records the feasibility check for Unity Windows Standalone IL2CPP support on this machine and a real end-to-end NREA run comparing a Mono baseline player with an IL2CPP hardened player built from the same first-party fixture.

Everything below is **MEASURED** on 2026-12-16 with Unity `6000.6.11f1`, Visual Studio Build Tools 2022 (MSVC `14.44.35207`), Windows SDK `10.0.26100.0` and `nrea 0.2.0` (built from the working tree at run time by the script). Raw evidence is in `benchmarks/raw/unity-demo-il2cpp/`; the dashboard is `benchmarks/results/unity-demo-il2cpp-dashboard.html`.

## Feasibility findings

The script checks every installed Unity editor for a complete Windows Standalone IL2CPP module. A complete module requires `Variations\il2cpp`, `Variations\win64_player_nondevelopment_il2cpp`, `Variations\win64_player_development_il2cpp`, `Editor\Data\il2cpp\build\deploy\il2cpp.exe`, `UnityLinker.exe` and `Editor\Data\il2cpp\libil2cpp`. Results (also in `benchmarks/raw/unity-demo-il2cpp/feasibility.json`):

| Installed editor | IL2CPP player variations | Module status |
|---|---|---|
| `6000.7.0f1` | none (only Mono variations: `mono`, `win32/win64/win_arm64_player_*_mono`) | **missing**. `Editor\Data\il2cpp` tools exist, but there is no `*il2cpp*` variation under `PlaybackEngines\windowsstandalonesupport\Variations`, so Unity cannot build a Windows IL2CPP player with this editor. `modules.json` lists `windows-il2cpp` as a downloadable module (`downloadSize` 284,349,448 bytes; `installedSize` 1,052,771,601 bytes). |
| `6000.6.11f1` | `il2cpp`, `win64_player_development_il2cpp`, `win64_player_nondevelopment_il2cpp`, `win32_*_il2cpp`, `win_arm64_*_il2cpp` | **complete and already installed** (all checks true). `modules.json` entry: "Windows Build Support (IL2CPP)", `downloadSize` 272,600,368 bytes, `installedSize` 1,125,907,660 bytes. File creation timestamps are 2026-11-28, i.e. the module pre-dated this task. |

Other feasibility facts:

- **C++ toolchain:** Visual Studio Build Tools 2022 is installed with `Microsoft.VisualStudio.Component.VC.Tools.x86.x64`; `cl.exe` and `link.exe` exist under MSVC `14.44.35207` (x64 host/target) and Windows SDK `10.0.26100.0` is present. Without this toolchain Unity could not compile the generated IL2CPP C++.
- **Unity Hub:** `Unity Hub.exe` was not found at the common install paths checked (`C:\Program Files\Unity Hub\Unity Hub.exe`, `C:\Program Files\Unity\Hub\Unity Hub.exe`, `C:\Program Files (x86)\Unity Hub\Unity Hub.exe`, `%LOCALAPPDATA%\Programs\Unity Hub\Unity Hub.exe`), although `%APPDATA%\UnityHub` contains Hub CLI logs/state. No module installation was attempted because a complete IL2CPP module already existed in `6000.6.11f1`; no license files, license state or Unity installation were modified.
- **Blocked path:** if no installed editor has a complete IL2CPP module (or the C++ toolchain is missing), `scripts/unity-il2cpp-e2e.ps1` writes `benchmarks/raw/unity-demo-il2cpp/feasibility.json` and `il2cpp-summary.json` with `status: "blocked"`, `moduleDetected: false`, the exact reason/checks and no fabricated IL2CPP numbers, then exits 0. On this machine the feasible path ran instead.

## What was added

`fixtures/unity-demo/Assets/Editor/NreaDemoBuild.cs` keeps `BuildWindows64` and `BuildWindows64Hardened` unchanged and adds `NreaDemoBuild.BuildWindows64Il2Cpp`:

1. Resolves the output from `NREA_UNITY_OUTPUT`, defaulting to `Builds/Windows64-Il2Cpp/NreaUnityDemo.exe`.
2. Fails honestly with exit code 2 and an exception if no `*il2cpp*` player variation is installed for the running editor.
3. Applies documented Unity Editor APIs before `BuildPipeline.BuildPlayer`:
   - `PlayerSettings.SetScriptingBackend(NamedBuildTarget.Standalone, ScriptingImplementation.IL2CPP)`
   - `PlayerSettings.SetIl2CppCompilerConfiguration(NamedBuildTarget.Standalone, Il2CppCompilerConfiguration.Release)`
   - `PlayerSettings.SetManagedStrippingLevel(NamedBuildTarget.Standalone, ManagedStrippingLevel.High)`
   - `PlayerSettings.stripEngineCode = true`
4. Builds release (`BuildOptions.None`, no `Development` flag) for `BuildTarget.StandaloneWindows64`.
5. Writes `nrea-hardened-build-metadata.json` next to the player with the settings read back from Unity plus measured sizes/file counts.

`scripts/unity-il2cpp-e2e.ps1` performs the feasibility check, copies the fixture to a temporary directory (so tracked ProjectSettings and `fixtures/unity-demo/Builds/Windows64` are untouched), builds the Mono baseline with `BuildWindows64` and the IL2CPP hardened player with `BuildWindows64Il2Cpp` using the selected editor, verifies the build exit codes/compile logs and read-back settings, runs both players' `--self-test`, compares artifacts, and runs `nrea compare`, `scan`, `protect --output`, `verify`, protected `scan` and `benchmark --runs 5` for both builds. It writes raw JSON evidence to `benchmarks/raw/unity-demo-il2cpp/` and the dashboard to `benchmarks/results/unity-demo-il2cpp-dashboard.html`, scrubbing personal paths.

## Measured results (final run)

### Build and hardening settings

| Item | Baseline | IL2CPP hardened |
|---|---|---|
| Build entry point | `BuildWindows64` | `BuildWindows64Il2Cpp` |
| Unity version | `6000.6.11f1` | `6000.6.11f1` |
| Target platform / named target | `StandaloneWindows64` / `Standalone` | `StandaloneWindows64` / `Standalone` |
| Scripting backend (read back) | `Mono2x` | `IL2CPP` |
| IL2CPP module detected | not applicable | `true` |
| IL2CPP compiler configuration (read back) | not applicable | `Release` |
| Managed stripping level (read back) | default | `High` (requested `High`) |
| `stripEngineCode` (read back) | default | `true` (requested `true`) |
| Development build | `false` | `false` |
| Build options | `[]` (`BuildOptions.None`) | `[]` (`BuildOptions.None`) |
| Unity batchmode exit code | `0` | `0` |
| Build result | `Succeeded`, errors `0`, warnings `0` | `Succeeded`, errors `0`, warnings `0` |
| Compile errors / compile warnings | `0` / `0` | `0` / `0` |
| Build wall-clock (includes first import for baseline) | `29.899 s` | `108.069 s` |
| `BuildSummary.totalSize` | `96,289,672` bytes | `237,578,871` bytes |
| Hook metadata `scriptingBackend` | `Mono2x` | `IL2CPP` |

Both builds ran in a temporary copy of the fixture with `NREA_UNITY_SCAN_ON_BUILD=0`; `nrea scan` was run explicitly afterwards. Three built-in module dependencies not shipped by `6000.6.11f1` (`com.unity.modules.localizationruntime`, `smartstrings`, `spritemask`) were removed from the temporary copy's manifest only.

### Self-test

| Build | Exit code | Marker | Result |
|---|---|---|---|
| Baseline (Mono2x) | `0` | `NREA-UNITY-DEMO SELF-TEST PASS checks=5 quote12=3199` | PASS |
| IL2CPP hardened | `0` | `NREA-UNITY-DEMO SELF-TEST PASS checks=5 quote12=3199` | PASS |

Markers are identical (`markersEqual: true`): the IL2CPP player computes the same synthetic pricing answers as the Mono baseline.

### Artifact sizes and file counts

Root `nrea-*` metadata is excluded, matching `nrea benchmark`/`compare`/`protect` semantics.

| Item | Baseline (Mono2x) | IL2CPP hardened | Delta |
|---|---|---|---|
| As-built files | `153` | `233` | `+80` |
| As-built bytes | `96,289,672` (91.83 MiB) | `237,578,871` (226.57 MiB) | `+141,289,199` |
| IL2CPP backup folder (`NreaUnityDemo_BackUpThisFolder_ButDontShipItWithYourGame/`) | absent | `211` files / `169,736,968` bytes (161.87 MiB) | - |
| IL2CPP excluding backup folder (shippable runtime estimate) | `153` files / `96,289,672` bytes (91.83 MiB) | `22` files / `67,841,903` bytes (64.70 MiB) | `-28,447,769` (-29.54%) |
| Changed / added / removed files | - | - | `4` changed / `215` added / `135` removed |
| Composite artifact SHA-256 | `ed4aec0e97aa8f076f0706be693e5f547fb82afc0dd89b656f835ffaa691ee0e` | `a4ab966ebe0c5564da914b146890bbc3f86dfe6f8a6721d98d186627c9f401c1` | - |

The as-built IL2CPP folder is larger than the Mono baseline because Unity writes its generated IL2CPP backup folder (103 `.cpp`, 56 `.c`, 48 `.dll`, 3 `.json` and `GameAssembly.pdb`, 77,950,976 bytes) into the build output. Unity's own folder name says it should not be shipped and the player runs without it; excluding that folder the IL2CPP runtime is 64.70 MiB vs 91.83 MiB for Mono. NREA operates on the folder exactly as Unity emitted it, and `nrea protect` removes/archives the backup folder's sources and PDB.

Key files from the final run:

| File | Baseline (Mono2x) | IL2CPP hardened | Changed |
|---|---|---|---|
| `NreaUnityDemo.exe` | `667,136` bytes, SHA-256 `0a90d9e8c6dc62034d2663b86d1ac8c91f4407ddf5b121e9a730fc1bb9a53ee0` | `667,136` bytes, SHA-256 `4723121063b3f48ad0b3c15300ac5fb172bc0908fc5e315bfa24612df7f91256` | yes (hash only) |
| `UnityPlayer.dll` | `39,114,664` bytes, SHA-256 `e5bb0a616dedd29013698ab1d0a8662883eb075e39161503f00953ccf16e75df` | `39,084,464` bytes, SHA-256 `80c2be07a05479c76319a9ec267303abe7fd77a491ae454a5c559184566a7928` | yes (-30,200 bytes) |
| `UnityCrashHandler64.exe` | `1,774,504` bytes, SHA-256 `a3423e79790b085bb5c3a8fe73ab029686c57b03ab118ffd4d93eb4cabb58bfa` | `1,774,512` bytes, SHA-256 `6707d0fe76eeaa9840ff1ee0b0df19fb9abc0b6fae67759707a8d7d22ec524bb` | yes (+8 bytes) |
| `GameAssembly.dll` | absent | `7,340,544` bytes, SHA-256 `e11791e8db247ef304c14561d4b1b28dcaf4b6fd6d92777d97169d0b5c1c9ec0` | added |
| `NreaUnityDemo_Data/Managed/Assembly-CSharp.dll` | `4,608` bytes, SHA-256 `742f178d4b301eeedde5dee72d1b39e439ca35eec403f9a98b9157d27f3c504f` | absent | removed |
| `NreaUnityDemo_Data/il2cpp_data/Metadata/global-metadata.dat` | absent | `2,168,570` bytes, SHA-256 `158ba486333d4322b99dfc1b905ca4da81e44135527228d0f246d6565b17cf6e` | added |
| `NreaUnityDemo_Data/boot.config` | `182` bytes, SHA-256 `43e3865306d3f7b925829a4a352a6f830e42d95dfb280b21c45128d1ef360165` | `182` bytes, SHA-256 `aa4d40f9b37eebf1d5e1c9d5c2d6dbca1cef168b9457dd6a4a12c77c6f9dc7c6` | yes (hash only) |
| `NreaUnityDemo_Data/globalgamemanagers` | `22,756` bytes, SHA-256 `b2e52b0d53cfa93d08b882198c2a4fd082e642335057f0fc595f8395dd98845c` | same | no |
| `NreaUnityDemo_Data/globalgamemanagers.assets` | `1,952` bytes, SHA-256 `97a30d9d36f850fdf7b92c0ed5cbd676e559bf2d943856e532bfd8925ad3a251` | same | no |

The four added non-backup runtime files are `GameAssembly.dll`, `baselib.dll`, `NreaUnityDemo_Data/il2cpp_data/Metadata/global-metadata.dat` and `NreaUnityDemo_Data/il2cpp_data/Resources/mscorlib.dll-resources.dat`. The 135 removed files are the Mono runtime (`MonoBleedingEdge/`) and the `NreaUnityDemo_Data/Managed/*.dll` managed assemblies (including `Assembly-CSharp.dll`); there is no `Managed/` managed-assembly folder in the IL2CPP player. Full lists are in `benchmarks/raw/unity-demo-il2cpp/artifact-comparison.json` and `compare-baseline-vs-il2cpp.json`.

### NREA benchmark (5 functional runs, memory sampled every 5 ms)

| Metric | Baseline (Mono2x) | IL2CPP hardened |
|---|---|---|
| Functional command | `NreaUnityDemo.exe -batchmode -nographics --self-test` | `NreaUnityDemo.exe -batchmode -nographics --self-test` |
| Passed / runs / failed | `5` / `5` / `0` | `5` / `5` / `0` |
| Exit codes | `0, 0, 0, 0, 0` | `0, 0, 0, 0, 0` |
| Raw run times (ms) | `3280, 2463, 2548, 2862, 15969` | `3050, 2255, 2332, 2267, 2423` |
| Min / median / max (ms) | `2463` / `2862` / `15969` | `2255` / `2332` / `3050` |
| Startup (min run, ms) | `2463.0` | `2255.0` |
| Peak working set (KiB) | `104,212` (101.77 MiB) | `78,860` (77.01 MiB) |

The baseline had one `15,969 ms` outlier (likely machine load; raw values are kept). The IL2CPP player passed all 5 runs and in this single run had lower median time (`2332 ms` vs `2862 ms`) and lower sampled peak working set (`78,860 KiB` vs `104,212 KiB`). Timing is machine-load dependent; peak memory is sampled every 5 ms and can miss shorter spikes.

### NREA scan / protect / verify

| Build | Original scan | `nrea protect --output` (standard policy) | `nrea verify` on protected copy | Protected scan |
|---|---|---|---|---|
| Baseline (Mono2x) | `154` files, `96,290,332` bytes, `1` finding (`0` critical, `0` high, `0` medium, `1` low `NREA-INT-001`, `0` info) | copied `153` files / `96,289,672` bytes, removed `0`, archived `0`, findings `1 -> 0` | OK, `153/153` verified, `0` missing/modified/unexpected | `0` findings (`155` files incl. manifest) |
| IL2CPP hardened (as built) | `235` files, `237,580,763` bytes, `162` findings (`0` critical, `160` high, `1` medium, `1` low, `0` info): `NREA-SRC-001` x159, `NREA-EXT-GITLEAKS` x1, `NREA-DBG-001` x1, `NREA-INT-001` x1 | copied `73` files / `70,989,089` bytes, removed `159`, archived `1`, findings `162 -> 0` | OK, `73/73` verified, `0` missing/modified/unexpected | `0` findings (`75` files incl. manifest) |

Details of the IL2CPP original scan findings:

- `NREA-SRC-001` x159 (high): generated IL2CPP C++/C source files (103 `.cpp` + 56 `.c`) inside Unity's `NreaUnityDemo_BackUpThisFolder_ButDontShipItWithYourGame/il2cppOutput/` backup folder, matched by the standard policy's shipped-source rules.
- `NREA-EXT-GITLEAKS` x1 (high): the external gitleaks scanner matched its `generic-api-key` rule at `il2cppOutput/Generics__10.cpp:22852` in the same generated backup folder. This is a generated-code text match and was not verified as a real secret; the evidence text is redacted. `nrea protect` removed that generated source file together with the other 158 source files, so the finding is gone in the protected copy.
- `NREA-DBG-001` x1 (medium): `NreaUnityDemo_BackUpThisFolder_ButDontShipItWithYourGame/GameAssembly.pdb` (77,950,976 bytes) debug symbols shipped in the build output; `nrea protect` archived it.
- `NREA-INT-001` x1 (low): no NREA integrity manifest at the release root, the expected baseline finding resolved by `nrea protect` writing the deterministic manifest.

The protected IL2CPP copy contains 73 copied files (the 22 non-backup runtime files plus 51 remaining non-source backup-folder `.dll`/`.json` files); the archived `GameAssembly.pdb` is moved outside the public output to `il2cpp-protected-private/`, and `nrea verify` confirms 73/73 files cleanly. The protected scan reports 0 findings across 75 files including generated manifest metadata. NREA `protect` and Unity build hardening are separate layers.

## Honest limitations

- **Editor version differs from the Mono hardened run.** Unity `6000.7.0f1` on this machine has no Windows Standalone IL2CPP player variations, so IL2CPP was verified with `6000.6.11f1`, and the Mono baseline was rebuilt with the same `6000.6.11f1` editor for a like-for-like comparison. The earlier `docs/unity-hardening.md` numbers were measured with `6000.7.0f1` and are not directly comparable to these sizes/timings.
- **IL2CPP is not obfuscation or tamper-proofing.** IL2CPP compiles managed code ahead of time to native code and strips managed metadata/engine code, but `GameAssembly.dll` and `global-metadata.dat` remain inspectable/reverse-engineerable. Keep authoritative logic and secrets server-side; client integrity is tamper evidence at best.
- **The as-built IL2CPP folder includes Unity's backup folder.** `*_BackUpThisFolder_ButDontShipItWithYourGame` contains generated C++ sources and `GameAssembly.pdb`; it is not required at runtime and inflates the as-built artifact to 226.57 MiB. The measured shippable estimate excluding it is 64.70 MiB (22 files). Do not present the as-built 226.57 MiB as runtime footprint without this caveat.
- **The gitleaks match is an unverified generated-code match.** It appeared in generated C++ inside the backup folder; it was not triaged as a real credential and should not be reported as a leaked secret.
- **Build time is not a hardening metric.** The baseline build was the first Unity invocation in the temporary project copy and included import; the IL2CPP build reused the imported project.
- **Single run and sampled memory.** Benchmark numbers come from one 5-run benchmark on this machine with one baseline outlier; memory is sampled every 5 ms and timing varies with load.
- **Hashes are per-build.** Re-running the script rebuilds both players; compare hashes only within the same recorded run.
- **Working-tree CLI build.** The script rebuilds `nrea` release (`cargo build --release -p nrea-cli`) when crate sources are newer than the binary; this run rebuilt `nrea 0.2.0` from the working tree, and the evidence reflects that binary (including the `NREA-EXT-GITLEAKS` external-scanner rule). The manifest written by `protect` is unsigned (integrity only).

## Reproduction

From the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/unity-il2cpp-e2e.ps1
```

Optional environment variables:

```powershell
$env:NREA_UNITY_PATH = "C:\Program Files\Unity\Hub\Editor\6000.6.11f1\Editor\Unity.exe"  # must have the IL2CPP module
$env:NREA_UNITY_KEEP_TEMP = "1"  # keep temporary project/build/log folder for inspection
```

The script:

1. Checks every installed Unity editor for a complete Windows IL2CPP module and checks the Visual Studio C++ toolchain and Unity Hub presence. If no editor has a complete IL2CPP module it writes `feasibility.json` and `il2cpp-summary.json` with `status: "blocked"`, `moduleDetected: false`, the exact reason and exits 0 without fabricating IL2CPP results.
2. Rebuilds `nrea` release CLI when needed (`cargo build --release -p nrea-cli`).
3. Copies the fixture to a temporary directory, points `com.nrea.shield` at the local package, sets the editor version, and builds `BuildWindows64` (Mono baseline) and `BuildWindows64Il2Cpp` (IL2CPP hardened) in batchmode, checking exit codes, compile errors/warnings and read-back settings (`scriptingBackend == IL2CPP`, `il2cppModuleDetected == true`, `Il2CppCompilerConfiguration == Release`, `managedStrippingLevel == High`, `stripEngineCode == true`, `development == false`).
4. Runs both players' `--self-test` and requires identical PASS markers.
5. Runs `nrea compare`, `nrea scan`, `nrea protect --output`, `nrea verify`, protected scan, and `nrea benchmark --runs 5` for both builds, plus artifact size/file-count comparison including the backup-folder breakdown.
6. Writes raw JSON evidence to `benchmarks/raw/unity-demo-il2cpp/` and the dashboard to `benchmarks/results/unity-demo-il2cpp-dashboard.html`, scrubbing personal paths.

Direct IL2CPP build (without the e2e comparison):

```powershell
$unity = "$env:ProgramFiles\Unity\Hub\Editor\6000.6.11f1\Editor\Unity.exe"
$env:NREA_UNITY_OUTPUT = (Join-Path (Get-Location) "fixtures\unity-demo\Builds\Windows64-Il2Cpp\NreaUnityDemo.exe")
& $unity -batchmode -nographics -quit -projectPath fixtures\unity-demo `
  -executeMethod Nrea.DemoEditor.NreaDemoBuild.BuildWindows64Il2Cpp `
  -logFile build-il2cpp.log
```

## Evidence files

- `benchmarks/raw/unity-demo-il2cpp/feasibility.json` - per-editor IL2CPP module detection, C++ toolchain check, Hub check, selected editor.
- `benchmarks/raw/unity-demo-il2cpp/hardening-metadata-il2cpp.json` - IL2CPP build settings/sizes read back from Unity.
- `benchmarks/raw/unity-demo-il2cpp/unity-build-metadata-baseline.json`, `unity-build-metadata-il2cpp.json` - `NreaBuildHook` metadata.
- `benchmarks/raw/unity-demo-il2cpp/unity-build-log-summary-baseline.json`, `unity-build-log-summary-il2cpp.json` - batchmode exit/wall time/compile error/warning summary.
- `benchmarks/raw/unity-demo-il2cpp/self-test.json` - baseline/IL2CPP player markers.
- `benchmarks/raw/unity-demo-il2cpp/artifact-comparison.json` - file counts/bytes/hashes, backup-folder breakdown, changed/added/removed files, key files, managed DLL set.
- `benchmarks/raw/unity-demo-il2cpp/compare-baseline-vs-il2cpp.json` - `nrea compare` output.
- `benchmarks/raw/unity-demo-il2cpp/scan-*.json`, `protect-*.json`, `verify-*.json`, `benchmark-*.json` - raw NREA reports.
- `benchmarks/raw/unity-demo-il2cpp/il2cpp-summary.json` - combined measured summary (`status: "verified"`).
- `benchmarks/results/unity-demo-il2cpp-dashboard.html` - self-contained HTML dashboard.
