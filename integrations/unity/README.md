# NREA Shield - Unity Editor integration

> **Verified in batchmode on Unity 6000.7.0f1** (Windows Standalone 64, Mono2x, `BuildPipeline.BuildPlayer`) on 2026-12-16 with the first-party synthetic fixture in `fixtures/unity-demo/`. The Editor assembly compiles with zero errors and zero warnings, `NreaBuildHook` writes `nrea-build-metadata.json` and runs its post-build `nrea scan`, and the full NREA pipeline (`scan`, `protect`, `verify`, `benchmark`) ran on the built player. The `NreaWindow` GUI was compiled in the Editor assembly but not clicked interactively in batchmode. Other Unity versions (including 2022.3, the declared minimum) have not been independently verified.

UPM package `com.nrea.shield` (`0.1.0`) that wraps the external `nrea` CLI for the Unity Editor:

- **NreaWindow** (`Tools > NREA Shield > NREA Window`): pick a release/build folder, choose a profile (`Audit`, `Standard`, `Hardened`), then run **Run Scan**, **Protect**, **Verify** or **Generate Report**.
- **NreaBuildHook** (`IPostprocessBuildWithReport`): after a successful build, writes `nrea-build-metadata.json` next to the build output (Unity version, target platform, build options / `Development` flag, scripting backend `Mono2x` or `IL2CPP`, output path, size, duration). When enabled, it then runs `nrea scan` on the build folder.
- **NreaSettings**: `EditorPrefs`-backed CLI path, profile, fail-on severity, and build-hook toggle. The `NREA_BIN` environment variable overrides the saved CLI path.

## Install

The package lives in `integrations/unity/` of the Nrea repository.

**Git URL** (Unity Package Manager > Add package from git URL):

```text
https://github.com/dolev159/Nrea.git?path=integrations/unity
```

**Local path** in your Unity project's `Packages/manifest.json`. Unity resolves `file:` paths relative to the `Packages` folder. For a project at the repository root the entry is `file:../integrations/unity`; for the fixture at `fixtures/unity-demo` it is three levels up:

```json
{
  "dependencies": {
    "com.nrea.shield": "file:../../../integrations/unity"
  }
}
```

The package has no dependencies beyond Unity's built-in Editor assemblies (`UnityEditor`, `UnityEngine`). The Editor assembly definition (`Editor/NreaEditor.asmdef`) is Editor-only.

## Requirements

- Unity 2022.3 or newer (uses `NamedBuildTarget` / `UnityEditor.Build.Reporting`). Verified on Unity 6000.7.0f1 with Windows Standalone Build Support installed.
- The `nrea` CLI binary, either on `PATH`, set via the `NREA_BIN` environment variable, or configured in the window's **CLI & build hook settings** section (stored in `EditorPrefs`).

## Usage

1. Open `Tools > NREA Shield > NREA Window`.
2. Select the release or build output folder with **Browse...**. The **Protected output** field defaults to the sibling folder `<folder>-protected`.
3. Pick a profile: `Audit`, `Standard` or `Hardened` (passed to the CLI lowercase).
4. Run a command:

   | Button | Command invoked |
   |---|---|
   | Run Scan | `nrea scan "<folder>" --profile <profile>` |
   | Protect | `nrea protect "<folder>" --output "<protected output>" --profile <profile> [--sign-key "<key>"]` |
   | Verify | `nrea verify "<protected output>"` when that folder exists, otherwise `nrea verify "<folder>"` |
   | Generate Report | `nrea scan "<folder>" --profile <profile> --json "<report path>"` |

   `Protect` stages a protected copy and never modifies the source folder; the `Hardened` profile requires a signing key (`--sign-key`), which can be set in **CLI & build hook settings**. `Verify` checks the staged copy's manifest. The CLI is launched through `System.Diagnostics.Process` with quoted arguments (Windows `CommandLineToArgvW`-style quoting); stdout, stderr and the exit code are shown in the window. Calls run synchronously on the Editor thread with a progress bar and a 5-minute timeout, so the Editor blocks until the CLI exits.
5. In **CLI & build hook settings**, optionally set the signing key path, enable **Run scan after Unity builds**, and choose the fail-on severity (`info`, `low`, `medium`, `high`, `critical`).

### Build hook metadata

After a successful player build, `NreaBuildHook` writes `nrea-build-metadata.json` into the build folder (next to the executable for file outputs, inside folder-style outputs such as WebGL, next to `.app` bundles for macOS). Example shape (from the verified Unity 6000.7.0f1 run):

```json
{
  "schema": "nrea.unity.build.v1",
  "generatedAtUtc": "2026-12-16T13:59:33.4316729Z",
  "nreaPackageVersion": "0.1.0",
  "unityVersion": "6000.7.0f1",
  "targetPlatform": "StandaloneWindows64",
  "buildOptions": [],
  "development": false,
  "scriptingBackend": "Mono2x",
  "outputPath": "<build output path>",
  "buildFolder": "<build folder>",
  "totalSizeBytes": 95943354,
  "totalTimeSeconds": 0,
  "totalErrors": 0,
  "totalWarnings": 0
}
```

On Unity 6000.7.0f1 the `BuildSummary` passed to `IPostprocessBuildWithReport` reported `totalSize == 0` (and `totalTime == 0`) before the totals were finalized. When `totalSize` is 0 the hook falls back to summing the files in the build folder, so `totalSizeBytes` is a real measured size. `totalTimeSeconds` still reflects the report value and may be `0` on this Unity version.

When **Run scan after Unity builds** is enabled, the hook then runs:

```sh
nrea scan "<buildFolder>" --profile <profile> --json "<buildFolder>/nrea-report.json" --fail-on <severity>
```

and logs the result (`Debug.Log` on success, `Debug.LogWarning` on failure). Because the metadata and report files start with `nrea-`, the scanner treats them as NREA metadata rather than release content.

## Verified end-to-end run (Unity 6000.7.0f1)

Fixture: `fixtures/unity-demo/` (synthetic tiered pricing rule in `Assets/Scripts/PricingRule.cs`, runtime `Assets/Scripts/DemoRuntime.cs` with a `--self-test` mode, and `Assets/Editor/NreaDemoBuild.cs` as the batchmode build entry point). The project references the package through `Packages/manifest.json` (`"com.nrea.shield": "file:../../../integrations/unity"`).

Command (from the repository root):

```powershell
powershell -ExecutionPolicy Bypass -File scripts/unity-e2e.ps1
```

What it runs:

1. `Unity.exe -batchmode -nographics -quit -projectPath fixtures/unity-demo -executeMethod Nrea.DemoEditor.NreaDemoBuild.BuildWindows64 -logFile <temp log>` with `NREA_BIN` pointing at `target\release\nrea.exe` and `NREA_UNITY_SCAN_ON_BUILD=1`.
   - Build target: `StandaloneWindows64`, scripting backend `Mono2x`, output `fixtures/unity-demo/Builds/Windows64/NreaUnityDemo.exe`.
   - Editor assembly `NreaEditor.dll` compiled with 0 errors / 0 warnings.
   - `NreaBuildHook` wrote `nrea-build-metadata.json` and its post-build scan passed (`nrea-report.json`).
2. Player smoke test: `NreaUnityDemo.exe -batchmode -nographics --self-test` exits 0 and logs `NREA-UNITY-DEMO SELF-TEST PASS checks=5 quote12=3199`.
3. `nrea scan` (baseline), `nrea protect --dry-run`, `nrea protect --profile standard`, `nrea verify`, `nrea compare`, `nrea scan` (protected), a controlled tamper check (`verify` must exit 1), `nrea benchmark --command "<exe>" -batchmode -nographics --self-test --runs 5` for baseline and protected copies, and `nrea report` to HTML.

Measured results on 2026-12-16:

| Step | Result |
|---|---|
| Unity batchmode build | exit 0, build result `Succeeded`, 0 errors, 0 warnings, 95,943,354 bytes |
| Hook metadata | `unityVersion 6000.7.0f1`, `StandaloneWindows64`, `Mono2x`, `totalSizeBytes 95943354` |
| Hook post-build scan | passed, report written |
| Baseline scan | 4 findings (0 critical, 0 high, 3 medium, 1 low) |
| Protect (standard) | copied 162 files, archived 3, findings 4 -> 0 |
| Verify (protected) | OK, 162/162 files verified |
| Tampered verify | failed as expected (exit 1, 1 modified file) |
| Benchmark baseline | 5/5 functional passed, median 2577 ms |
| Benchmark protected | 5/5 functional passed, median 2656 ms |

Raw evidence: `benchmarks/raw/unity-demo/` (`scan-baseline.json`, `protect-dryrun.json`, `protect.json`, `verify.json`, `compare.json`, `scan-protected.json`, `verify-tampered.json`, `benchmark-baseline.json`, `benchmark-protected.json`, `unity-build-metadata.json`, `unity-hook-scan-report.json`) and dashboard `benchmarks/results/unity-demo-dashboard.html`.

## CI invocation

The Editor integration is optional in CI; the build step can run the CLI directly on the Unity build output:

```sh
export NREA_BIN=/path/to/nrea
"$NREA_BIN" scan "Builds/StandaloneWindows64" \
  --profile standard \
  --json nrea-report.json \
  --fail-on high
```

If the build hook is enabled in the Editor build machine's `EditorPrefs` (or via `NreaSettings.ScanOnBuild` from an `-executeMethod` script as the fixture does), the same scan also runs after the player build.

## Limitations

- Verified only on Unity 6000.7.0f1 (Windows 11, Windows Standalone 64, Mono2x, batchmode). Unity 6000.6.11f1 is installed on the verification machine but was not used for the recorded run; older versions are untested.
- `NreaWindow` was compiled inside the Editor assembly but its IMGUI buttons were not exercised interactively in batchmode; the CLI invocation path it shares with `NreaBuildHook` was exercised by the hook scan and the E2E script.
- Uses the Nrea CLI flags `--profile`, `--json`, `--output` (protect) and `--fail-on` as implemented by this repository's `crates/nrea-cli`; adjust the argument arrays in `NreaWindow.cs` / `NreaBuildHook.cs` if the CLI changes.
- `Verify` has no profile flag in the CLI; it checks the staged protected copy's manifest and signature (if any).
- Uses manual JSON string building (no `System.Text.Json` dependency) to stay compatible with Unity's .NET profile.
- CLI execution is synchronous on the Editor thread; long scans block the Editor.
- `NreaBuildHook` runs only for successful builds (`BuildResult.Succeeded`) and logs scan failures as warnings without failing the build.
- `totalTimeSeconds` in the build metadata can be `0` on Unity 6000.7.0f1 because the build report totals are not finalized at post-process time; `totalSizeBytes` is backfilled from the build folder.
- No Unity Test Framework tests are included; the batchmode E2E script is the regression check.
