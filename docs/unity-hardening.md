# Unity build-level hardening (fixture: `fixtures/unity-demo`)

This document records a real hardened Unity Windows Standalone build variant and measures whether build-level hardening changes executable artifacts while preserving the fixture's self-test behavior.

Everything below is **MEASURED** on 2026-12-16 with Unity `6000.7.0f1` and the repository's `nrea 0.2.0` CLI. Raw evidence is in `benchmarks/raw/unity-demo-hardened/`; the dashboard is `benchmarks/results/unity-demo-hardened-dashboard.html`.

## What was done

`fixtures/unity-demo/Assets/Editor/NreaDemoBuild.cs` keeps the existing `NreaDemoBuild.BuildWindows64` entry point unchanged and adds `NreaDemoBuild.BuildWindows64Hardened`:

1. Resolves the output from `NREA_UNITY_OUTPUT`, defaulting to `Builds/Windows64-Hardened/NreaUnityDemo.exe` (so the baseline `Builds/Windows64` folder is not overwritten).
2. Detects whether the Windows Standalone IL2CPP player variation is installed by looking for a `*il2cpp*` directory under `Editor/Data/PlaybackEngines/windowsstandalonesupport/Variations`.
3. Applies documented Unity Editor APIs before `BuildPipeline.BuildPlayer`:
   - `PlayerSettings.SetScriptingBackend(NamedBuildTarget.Standalone, backend)` where `backend` is `IL2CPP` only when the IL2CPP variation is detected, otherwise `Mono2x`.
   - `PlayerSettings.SetIl2CppCompilerConfiguration(NamedBuildTarget.Standalone, Il2CppCompilerConfiguration.Release)` only in the IL2CPP branch.
   - `PlayerSettings.SetManagedStrippingLevel(NamedBuildTarget.Standalone, ManagedStrippingLevel.High)`.
   - `PlayerSettings.stripEngineCode = true`.
4. Builds with `BuildTarget.StandaloneWindows64` and `BuildOptions.None` (release; no `Development` flag; `StrictMode` was not used).
5. After a successful build, writes `nrea-hardened-build-metadata.json` next to the player with the hardening settings read back from Unity, `BuildSummary` fields, and measured runtime/folder file counts and bytes.

On the installed editor, the IL2CPP branch was not taken:

- `Editor/Data/il2cpp` exists, but `Editor/Data/PlaybackEngines/windowsstandalonesupport/Variations/` contains only Mono player variations (`win64_player_development_mono`, `win64_player_nondevelopment_mono`, `win32_player_*`, `win_arm64_player_*`) and no `*il2cpp*` variation.
- Therefore the hardened player is honestly recorded as `scriptingBackend: Mono2x`, `il2cppModuleDetected: false`, `il2cppCompilerConfiguration: NotApplicable`. IL2CPP was not faked.

## Measured results (final run)

### Build and hardening settings

| Item | Baseline | Hardened |
|---|---|---|
| Build entry point | `BuildWindows64` | `BuildWindows64Hardened` |
| Unity version | `6000.7.0f1` | `6000.7.0f1` |
| Target platform / named target | `StandaloneWindows64` / `Standalone` | `StandaloneWindows64` / `Standalone` |
| Scripting backend | `Mono2x` | `Mono2x` (IL2CPP module unavailable) |
| IL2CPP module detected | — | `false` |
| Managed stripping level | default | `High` (read back: `High`) |
| `stripEngineCode` | default | `true` (read back: `true`) |
| Development build | `false` | `false` |
| Build options | `[]` (`BuildOptions.None`) | `[]` (`BuildOptions.None`) |
| Unity batchmode exit code | `0` | `0` |
| Build result | `Succeeded` | `Succeeded` |
| Compile errors / compile warnings | `0` / `0` | `0` / `0` |
| Runtime files (excluding root `nrea-*` metadata) | `165` | `101` |
| Runtime bytes | `95,943,354` (91.50 MiB) | `71,942,402` (68.61 MiB) |
| Runtime bytes delta | — | `-24,000,952` (-25.02%) |

The script built both variants in a temporary copy of the fixture so the tracked project settings and the existing baseline build in `fixtures/unity-demo/Builds/Windows64` were not modified. `NREA_UNITY_SCAN_ON_BUILD` was `0` for these builds; the script runs `nrea scan` explicitly.

### Self-test

| Build | Exit code | Marker | Result |
|---|---|---|---|
| Baseline | `0` | `NREA-UNITY-DEMO SELF-TEST PASS checks=5 quote12=3199` | PASS |
| Hardened | `0` | `NREA-UNITY-DEMO SELF-TEST PASS checks=5 quote12=3199` | PASS |

Markers are identical (`markersEqual: true`).

### NREA benchmark (5 functional runs, memory sampled every 5 ms)

| Metric | Baseline | Hardened |
|---|---|---|
| Functional command | `NreaUnityDemo.exe -batchmode -nographics --self-test` | `NreaUnityDemo.exe -batchmode -nographics --self-test` |
| Passed / runs / failed | `5` / `5` / `0` | `5` / `5` / `0` |
| Exit codes | `0, 0, 0, 0, 0` | `0, 0, 0, 0, 0` |
| Raw run times (ms) | `2572, 2573, 2550, 2569, 2853` | `2403, 2420, 2369, 2422, 2394` |
| Min / median / max (ms) | `2550` / `2572` / `2853` | `2369` / `2403` / `2422` |
| Startup (min run, ms) | `2550.0` | `2369.0` |
| Peak working set (KiB) | `110,268` | `89,668` |
| Artifact files / bytes | `165` / `95,943,354` | `101` / `71,942,402` |
| Composite artifact SHA-256 | `e6a0081af9edf6c019d3a5064415b9a829f097ed5eb972bf3990682139a83fa9` | `84264fe194b4bca81ee648787a12e15d67c79152573aa75bd59164a6711e343a` |

In this single run the hardened player was faster (median `2403 ms` vs `2572 ms`) and used less peak working set (`89,668 KiB` vs `110,268 KiB`), consistent with loading fewer managed assemblies. Timing is machine-load dependent; the raw per-run values are in the evidence JSON. Peak memory is sampled every 5 ms and can miss shorter spikes.

### Artifact comparison

Comparing runtime files (root `nrea-*` metadata excluded, matching `nrea benchmark`/`compare`/`protect` semantics):

| Item | Baseline | Hardened | Change |
|---|---|---|---|
| Runtime files | `165` | `101` | `-64` removed, `0` added, `55` changed |
| Managed DLLs under `NreaUnityDemo_Data/Managed/` | `118` | `54` | `-64` removed; all `54` remaining DLLs changed size/hash |
| Non-managed changed files | — | — | only `NreaUnityDemo_Data/boot.config` |

Key files (from the final recorded run):

| File | Baseline | Hardened | Changed |
|---|---|---|---|
| `NreaUnityDemo.exe` | `575,488` bytes, SHA-256 `7f9c820919ec26686c2eb043e2c920a0c045c5fe78350df93638f22f1b745f54` | `575,488` bytes, same SHA-256 | no |
| `UnityPlayer.dll` | `40,528,296` bytes, SHA-256 `f763ee9c23e8b83583d2cb0577f73f8079a4c722c2e8b36a00e9cfa05a207b83` | `40,528,296` bytes, same SHA-256 | no |
| `UnityCrashHandler64.exe` | `1,550,248` bytes, SHA-256 `d65b5e1990b588605264f95b6b196bb01ad10a7984f6a4db2c4e791dcde680be` | `1,550,248` bytes, same SHA-256 | no |
| `NreaUnityDemo_Data/Managed/Assembly-CSharp.dll` | `6,144` bytes, SHA-256 `9194b6cb6fd70dc92d9389f62ca34e107d425fe8daca420e112be98c41a89f5b` | `5,120` bytes, SHA-256 `379550db7020fbc5fad2d519773bccce71314ab7623071db488e479bc8fa9bf5` | yes (-1,024 bytes) |
| `NreaUnityDemo_Data/boot.config` | `182` bytes, SHA-256 `0cd6dff9ba411deb4d6ee1f8df29413be45bb985a69a45596db8725b87cd1ed1` | `182` bytes, SHA-256 `6b58da342ee3975fc9e19e132732fc631981406b2fd62a3167a57c2ecbf3d9c4` | yes (hash only) |
| `NreaUnityDemo_Data/globalgamemanagers` | `23,972` bytes, SHA-256 `e046578d5e12ae67994897fb0966a3fa614973efa2a5eb00f6b4ace1d5c413dc` | same | no |

Removed managed assemblies include unused framework and engine modules such as `System.Data.dll`, `System.Drawing.dll`, `System.Net.Http.dll`, `netstandard.dll`, `UnityEngine.ClothModule.dll`, `UnityEngine.TerrainPhysicsModule.dll`, `UnityEngine.VectorGraphicsModule.dll`, and `UnityEngine.WindModule.dll`. Retained assemblies such as `Assembly-CSharp.dll`, `mscorlib.dll`, `System.dll`, `UnityEngine.CoreModule.dll`, and `UnityEngine.UIElementsModule.dll` were stripped to smaller files. The complete list is in `artifact-comparison.json`.

Full changed/added/removed lists and all managed DLL entries are in `benchmarks/raw/unity-demo-hardened/artifact-comparison.json`.

### NREA scan / protect / verify

| Build | Original scan | `nrea protect --output` (standard policy) | `nrea verify` on protected copy | Protected scan |
|---|---|---|---|---|
| Baseline | `166` files, `95,944,017` bytes, `1` finding (`0` critical, `0` high, `0` medium, `1` low `NREA-INT-001`, `0` info) | copied `165` files / `95,943,354` bytes, removed `0`, archived `0`, findings `1 -> 0` | OK, `165/165` verified, `0` missing/modified/unexpected | `0` findings |
| Hardened | `103` files, `71,944,333` bytes, `1` finding (`0` critical, `0` high, `0` medium, `1` low `NREA-INT-001`, `0` info) | copied `101` files / `71,942,402` bytes, removed `0`, archived `0`, findings `1 -> 0` | OK, `101/101` verified, `0` missing/modified/unexpected | `0` findings |

The only original scan finding in both builds is the expected low `NREA-INT-001` ("No NREA integrity manifest found in release root"). `protect` writes the deterministic integrity manifest; it did not need to remove or archive any files from this fixture.

## Honest limitations

- **Mono, not IL2CPP, on this machine.** The installed Unity `6000.7.0f1` has no Windows Standalone IL2CPP player variation (only Mono variations under `PlaybackEngines/windowsstandalonesupport/Variations`), so the hardened build stays on `Mono2x`. No IL2CPP compiler configuration or native C++ code generation was applied. On an editor with Windows Build Support (IL2CPP) installed, the same code path selects `IL2CPP` and sets `Il2CppCompilerConfiguration.Release`, but that branch was not executed here.
- **Managed stripping is not obfuscation.** High managed stripping and `stripEngineCode` remove unused engine modules, shrink managed framework/engine DLLs, and changed `Assembly-CSharp.dll` from 6,144 to 5,120 bytes, but business logic in managed assemblies remains inspectable/decompilable. Do not claim that this makes client logic unreadable or tamper-proof.
- **Native player binaries did not change.** On Mono, `NreaUnityDemo.exe`, `UnityPlayer.dll`, and `UnityCrashHandler64.exe` are byte-identical between baseline and hardened builds. The build-level changes are in managed assemblies, `boot.config`, and the reduced file set.
- **Hashes are per-build.** Re-running the script produced different SHA-256 values for rebuilt baseline and hardened files while the file counts and byte totals stayed stable (`165` / `95,943,354` and `101` / `71,942,402`). The script always compares baseline and hardened artifacts built in the same run. Do not compare a hash from one run against a hash from another run.
- **Build time is not a clean comparison.** The baseline build was the first Unity invocation in the temporary project copy and included project import; the hardened build reused the imported project. Build times are therefore not used as a hardening metric.
- **Single run and sampled memory.** Functional timing and peak working-set numbers come from one 5-run benchmark on this machine. Memory is sampled every 5 ms, so very short spikes can be missed, and timing varies with load.
- **NREA `protect` and Unity build hardening are separate layers.** Here `protect` only added the manifest; build hardening is what reduced files and changed managed assemblies. Neither replaces server-side authoritative logic or runtime tamper detection.

## Reproduction

From the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/unity-hardened-e2e.ps1
```

Optional environment variables:

```powershell
$env:NREA_UNITY_PATH = "C:\Program Files\Unity\Hub\Editor\6000.7.0f1\Editor\Unity.exe"
$env:NREA_UNITY_KEEP_TEMP = "1"  # keep temporary project/build/log folder for inspection
```

The script:

1. Rebuilds `nrea` release CLI when needed (`cargo build --release -p nrea-cli`).
2. Copies the fixture to a temporary directory, points `com.nrea.shield` at the local package, and builds both `BuildWindows64` (baseline) and `BuildWindows64Hardened` (hardened) in batchmode with compile error/warning checks.
3. Runs both players' `--self-test`, comparing markers.
4. Runs `nrea compare`, `nrea scan`, `nrea protect --output`, `nrea verify`, protected scan, and `nrea benchmark --runs 5` for both builds.
5. Writes raw JSON evidence to `benchmarks/raw/unity-demo-hardened/` and the dashboard to `benchmarks/results/unity-demo-hardened-dashboard.html`, scrubbing personal paths from evidence.

Direct hardened build (without the e2e comparison):

```powershell
$unity = "$env:ProgramFiles\Unity\Hub\Editor\6000.7.0f1\Editor\Unity.exe"
$env:NREA_UNITY_OUTPUT = (Join-Path (Get-Location) "fixtures\unity-demo\Builds\Windows64-Hardened\NreaUnityDemo.exe")
& $unity -batchmode -nographics -quit -projectPath fixtures\unity-demo `
  -executeMethod Nrea.DemoEditor.NreaDemoBuild.BuildWindows64Hardened `
  -logFile build-hardened.log
```

## Evidence files

- `benchmarks/raw/unity-demo-hardened/hardening-metadata-hardened.json` — hardened build settings/sizes written by `BuildWindows64Hardened` (paths rewritten to relative labels).
- `benchmarks/raw/unity-demo-hardened/unity-build-metadata-baseline.json`, `unity-build-metadata-hardened.json` — `NreaBuildHook` metadata.
- `benchmarks/raw/unity-demo-hardened/unity-build-log-summary-baseline.json`, `unity-build-log-summary-hardened.json` — batchmode exit/compile error/warning summary.
- `benchmarks/raw/unity-demo-hardened/self-test.json` — baseline/hardened player markers.
- `benchmarks/raw/unity-demo-hardened/artifact-comparison.json` — file counts/bytes/hashes, changed/added/removed files, key files, managed DLL set.
- `benchmarks/raw/unity-demo-hardened/compare-baseline-vs-hardened.json` — `nrea compare` output.
- `benchmarks/raw/unity-demo-hardened/scan-*.json`, `protect-*.json`, `verify-*.json`, `benchmark-*.json` — raw NREA reports.
- `benchmarks/raw/unity-demo-hardened/hardening-summary.json` — combined measured summary.
- `benchmarks/results/unity-demo-hardened-dashboard.html` — self-contained HTML dashboard.
