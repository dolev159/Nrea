# NREA Shield — Unity Editor integration (experimental)

> **Experimental, not runtime-verified.** This package was written without a Unity Editor available in this repository. The C# code targets documented Unity 2022.3+ Editor APIs, but it has not been compiled or run inside Unity. Treat it as a starting point and verify it with a real Unity build before relying on it.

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

**Local path** in your Unity project's `Packages/manifest.json` (adjust the relative path; paths are relative to the `Packages` folder):

```json
{
  "dependencies": {
    "com.nrea.shield": "file:../../integrations/unity"
  }
}
```

The package has no dependencies beyond Unity's built-in Editor assemblies (`UnityEditor`, `UnityEngine`). The Editor assembly definition (`Editor/NreaEditor.asmdef`) is Editor-only.

## Requirements

- Unity 2022.3 or newer (uses `NamedBuildTarget` / `UnityEditor.Build.Reporting`).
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

After a successful player build, `NreaBuildHook` writes `nrea-build-metadata.json` into the build folder (next to the executable for file outputs, inside folder-style outputs such as WebGL, next to `.app` bundles for macOS). Example shape:

```json
{
  "schema": "nrea.unity.build.v1",
  "generatedAtUtc": "2026-01-01T00:00:00.0000000Z",
  "nreaPackageVersion": "0.1.0",
  "unityVersion": "2022.3.0f1",
  "targetPlatform": "StandaloneWindows64",
  "buildOptions": ["Development"],
  "development": true,
  "scriptingBackend": "Mono2x",
  "outputPath": "<build output path>",
  "buildFolder": "<build folder>",
  "totalSizeBytes": 0,
  "totalTimeSeconds": 0,
  "totalErrors": 0,
  "totalWarnings": 0
}
```

When **Run scan after Unity builds** is enabled, the hook then runs:

```sh
nrea scan "<buildFolder>" --profile <profile> --json "<buildFolder>/nrea-report.json" --fail-on <severity>
```

and logs the result (`Debug.Log` on success, `Debug.LogWarning` on failure). Because the metadata and report files start with `nrea-`, the scanner treats them as NREA metadata rather than release content.

## CI invocation

The Editor integration is optional in CI; the build step can run the CLI directly on the Unity build output:

```sh
export NREA_BIN=/path/to/nrea
"$NREA_BIN" scan "Builds/StandaloneWindows64" \
  --profile standard \
  --json nrea-report.json \
  --fail-on high
```

If the build hook is enabled in the Editor build machine's `EditorPrefs`, the same scan also runs after the player build.

## Limitations

- **Not verified inside a Unity Editor in this repository.** No Unity installation was available; compilation, domain reload, window behavior and the build hook have not been runtime-tested. A real Unity build is required before claiming full support.
- Uses the Nrea CLI flags `--profile`, `--json`, `--output` (protect) and `--fail-on` as implemented by this repository's `crates/nrea-cli`; adjust the argument arrays in `NreaWindow.cs` / `NreaBuildHook.cs` if the CLI changes.
- `Verify` has no profile flag in the CLI; it checks the staged protected copy's manifest and signature (if any).
- Uses manual JSON string building (no `System.Text.Json` dependency) to stay compatible with Unity's .NET profile.
- CLI execution is synchronous on the Editor thread; long scans block the Editor.
- `NreaBuildHook` runs only for successful builds (`BuildResult.Succeeded`) and logs scan failures as warnings without failing the build.
- No Unity Test Framework tests are included.
- `.meta` files are hand-written with fixed GUIDs and have not been validated by Unity's importer.
