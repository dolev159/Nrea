# Real Unreal Engine output validation (NOT MEASURED)

> **Status: NOT MEASURED (2026-12-17 UTC).** No Unreal Engine editor or packaging toolchain
> was available on the validation host. No real Unreal project was created, nothing was cooked
> or packaged, and no real `.pak`, `.utoc`, or `.ucas` output was produced or scanned. The
> existing `benchmarks/raw/unreal-demo/` evidence remains **synthetic fixture evidence** only
> (see [Unreal Engine release auditing](unreal-auditing.md)). No engine, launcher, SDK, or
> package was installed or downloaded.

## 1. Result summary

| Item | Result |
|---|---|
| Real Unreal Engine project creation | **NOT MEASURED** — no editor or packaging toolchain found |
| Real cook/package with `RunUAT` / `UnrealPak` | **NOT MEASURED** — no UAT, UnrealPak, or editor binaries found |
| Real `.pak` scanned by `nrea scan` and `integrations/unreal/` adapters | **NOT MEASURED** — no real `.pak` produced |
| Real IoStore `.utoc`/`.ucas` scanned | **NOT MEASURED** — no real IoStore output produced |
| `scripts/unreal-real-e2e.ps1` | **Not created** — could not be exercised against real output |
| `benchmarks/raw/unreal-real/` | **Not created** — no measured results and no fabricated evidence |
| Tracked fixtures and existing docs | **Unchanged by this task** — only this new document was created |

## 2. Exact availability checks performed

All checks were read-only, run from the repository root on the Windows validation host on
2026-12-17 UTC. No installer, launcher, download, or network access was used.

| Check | What was checked | Observed result |
|---|---|---|
| Command lookup | `Get-Command UnrealEditor.exe, UnrealEditor-Cmd.exe, RunUAT.bat, UnrealPak.exe, UnrealBuildTool.exe -All`; `where.exe` for `UnrealEditor.exe`, `UnrealEditor-Cmd.exe`, `RunUAT.bat`, `UnrealPak.exe`, `UnrealBuildTool.exe` | No matches (`where.exe` exit code 1) |
| `PATH` and environment | `PATH` entries matching `Epic`, `Unreal`, `UE_`, or `UE5`; environment variables matching `UNREAL`, `UE_`, or `EPIC` | None |
| Windows install registry | `HKLM:\SOFTWARE\EpicGames\Unreal Engine` | Only `5.7`, with `InstalledDirectory` = `C:\Program Files\Epic Games\UE_5.7` |
| Registered path on disk | `Test-Path` for `C:\Program Files\Epic Games` and `C:\Program Files\Epic Games\UE_5.7` | Both **False** — the registry value is a stale trace with no engine files |
| Other engine registration keys | `HKLM:\SOFTWARE\WOW6432Node\EpicGames\Unreal Engine`; `HKCU:\SOFTWARE\Epic Games\Unreal Engine\Builds` | Absent; no source-build registration |
| Launcher registration | `HKLM:\SOFTWARE\EpicGames\EpicGamesLauncher`; `HKCU:\SOFTWARE\Epic Games\Epic Games Launcher` | Absent |
| Launcher manifest | `%ProgramData%\Epic\UnrealEngineLauncher\LauncherInstalled.dat` | Absent; `%ProgramData%\Epic` is absent |
| Launcher user data | `%LOCALAPPDATA%\EpicGamesLauncher` | Absent |
| Common install directories | `%ProgramFiles%\Epic Games`, `%ProgramFiles(x86)%\Epic Games`, `C:\Epic Games`, `D:\Epic Games`, `D:\Program Files\Epic Games`, `E:\Epic Games`, `%LOCALAPPDATA%\UnrealEngine`, `%USERPROFILE%\Documents\Unreal Projects` | Only `%ProgramFiles(x86)%\Epic Games` (empty, 0 children) and `%LOCALAPPDATA%\UnrealEngine` exist |
| Local Unreal Engine app data | Recursive listing of `%LOCALAPPDATA%\UnrealEngine` | Contains only `5.5\Saved\Config\WindowsEditor\Manifest.ini` (25 bytes: `[Manifest]` / `Version=2`) and an empty `5.7\Saved\Config\WindowsEditor`; no engine binaries or projects |
| Other common roots | `C:\UE_5.7`, `C:\UE5`, `C:\UE`, `C:\UnrealEngine`, `D:\UE_5.7`, `D:\UE5`, `D:\UE`, `D:\UnrealEngine`, `D:\Program Files\Epic Games\UE_5.7`, `E:\UE_5.7`, `E:\Epic Games`, `D:\Epic Games\UE_5.7` | All absent |
| Installed programs | `HKLM` / `HKCU` uninstall registry keys with `DisplayName` matching `Unreal` or `Epic` | No entries |
| Start Menu shortcuts | `%ProgramData%` and `%APPDATA%` Start Menu trees matching `Unreal` or `Epic` | No shortcuts |
| Bounded filesystem binary search | Recursive search to depth 4 under `%ProgramFiles%`, `%ProgramFiles(x86)%`, `D:\`, `%PUBLIC%`, `%ProgramData%` for `UnrealEditor.exe`, `UnrealEditor-Cmd.exe`, `UnrealPak.exe`, `RunUAT.bat`, `UnrealBuildTool.exe`, `UnrealBuildTool.dll` | 0 files found |
| Bounded filesystem directory search | Recursive directory search to depth 3 under the same roots for `Epic Games`, `UnrealEngine`, `Unreal Engine`, `UE_5.*`, `UE_4.27` | Only the empty `%ProgramFiles(x86)%\Epic Games` directory |
| Filesystem drives | `Get-PSDrive -PSProvider FileSystem` | Only `C:` and `D:` |

The registry entry and empty `Saved\Config` folders are installer/editor traces, not an Unreal
Engine installation. Without `UnrealEditor.exe`/`UnrealEditor-Cmd.exe`, `RunUAT.bat`, and
`UnrealPak.exe` there is no supported local way to create, cook, or package a real Unreal
project. The bounded filesystem search did not walk every directory in every user profile, but
the PATH, environment, registry, launcher, common-path, and bounded-search checks all agree.

## 3. What was deliberately not done

- No Epic Games Launcher or Unreal Engine installation/download was attempted.
- No synthetic `.pak`/`.utoc` was relabeled or copied as "real" evidence, and no evidence under
  `benchmarks/raw/unreal-real/` was created.
- `scripts/unreal-real-e2e.ps1` was not added as an unverified script; it should be created and
  exercised only on a host with a real engine toolchain.
- No tracked fixture, existing document, shared status file, or evidence file was modified by
  this validation task.
- No packaged game binary or other untrusted content was executed.

## 4. Concrete future validation recipe

Use this recipe on a Windows x64 host with a real Unreal Engine 5.x editor and Windows packaging
support already installed (including `Engine\Binaries\Win64\UnrealEditor-Cmd.exe`,
`Engine\Build\BatchFiles\RunUAT.bat`, and `Engine\Binaries\Win64\UnrealPak.exe`). Do not
auto-install or download anything. A C++ toolchain supported by that engine version is needed if
the minimal project uses a C++ module.

### 4.1 Prerequisites and fail-fast checks

1. Confirm the engine install:
   - Prefer an explicit `NREA_UNREAL_ROOT` environment variable pointing at the engine root.
   - Otherwise read `HKLM:\SOFTWARE\EpicGames\Unreal Engine\<version>\InstalledDirectory` and
     accept it only if the three binaries above exist under that directory.
   - If no real editor/UAT/UnrealPak is found, stop with a clear `NOT MEASURED` result; do not
     fall back to the synthetic fixture.
2. Build the scanner: `cargo build --release -p nrea-cli` (produces `target\release\nrea.exe`).
3. Confirm Node.js 22+ and run `node --test integrations/unreal/scan-unreal.test.mjs` first so
   adapter unit regressions are separated from real-output results.
4. Record the engine version/build string from the engine's `Build.version` or editor output.

### 4.2 Temporary first-party project

Create a unique temporary root under `[System.IO.Path]::GetTempPath()` (for example
`nrea-unreal-real-<guid>`) and build everything inside it. Never modify tracked fixtures. Remove
the temporary root in a `finally` block unless `NREA_UNREAL_KEEP_TEMP=1`.

The temporary project should be minimal and first-party, for example:

- `NreaReal.uproject` with `EngineAssociation` matching the detected engine version.
- One tiny Runtime C++ module (`Source/NreaReal.Target.cs`, `Source/NreaRealEditor.Target.cs`,
  `Source/NreaReal/NreaReal.Build.cs`, `NreaReal.cpp`, and a minimal game mode) with no
  third-party code or assets.
- `Config/DefaultEngine.ini` and `Config/DefaultGame.ini` selecting the project's default map
  and game mode.
- One tiny first-party map saved inside the temporary project (for example created with an
  editor Python commandlet using the engine's level-creation API, or equivalent minimal editor
  automation). Assert that the saved `.umap` exists before cooking.

Do not copy engine templates, marketplace content, or anything with unclear licensing.

### 4.3 Real cook and package

Run UAT from the temporary project, capturing stdout/stderr to a temporary log and failing on a
nonzero exit code. A typical Shipping Win64 package invocation is:

```powershell
& $runUat BuildCookRun `
  "-project=$tempProject\NreaReal.uproject" `
  -noP4 -platform=Win64 -clientconfig=Shipping `
  -build -cook -stage -pak -archive `
  "-archivedirectory=$tempOut" -utf8output -unattended -nullrhi
```

Notes for the future script:

- Verify the actual archived/staged release tree instead of assuming its directory name.
- Require at least one non-empty `.pak` under the packaged `Content\Paks` directory for the
  real-pak gate. Record whether the engine also emitted IoStore `.utoc`/`.ucas` by default; if
  the chosen engine/version emits only IoStore with these flags, run an additional explicit
  packaging invocation that produces a `.pak` and record both invocations. Never rename or
  fabricate containers.
- If IoStore is emitted (or explicitly requested with the engine's IoStore option), record all
  `.utoc` and paired `.ucas` files, their sizes, and SHA-256 hashes.
- Do not launch the packaged game executable; only cook, package, hash, and scan output.

### 4.4 Run NREA and the standalone Unreal adapters on real output

Use the real staged/archived release directory and the real individual containers:

```powershell
target\release\nrea.exe scan <staged-release-dir> --json <temp-raw>\core-tree-scan.json
node integrations\unreal\scan-unreal.mjs <staged-release-dir> --json <temp-raw>\adapter-tree-scan.json --fail-on high
node integrations\unreal\scan-unreal.mjs <path-to-real.pak> --json <temp-raw>\adapter-single-pak.json --fail-on high
node integrations\unreal\scan-unreal.mjs <path-to-real.utoc> --json <temp-raw>\adapter-single-utoc.json --fail-on high
```

Record every exit code. For the adapter, `0` means no findings at/above the gate and `1` means
policy findings; `2` is a usage/IO error and must fail the run. For `nrea scan`, record `0` or
`1` according to the default policy gate and fail on unexpected errors. Optionally generate an
HTML report from the real core scan with `nrea report`.

### 4.5 Path hygiene, evidence, and acceptance

- Copy only scrubbed outputs into `benchmarks/raw/unreal-real/`: per-command JSON reports,
  scrubbed stdout/stderr, and `summary.json` labeled `MEASURED`.
- Scrub all text before writing evidence: replace the temporary root with `<TEMP>`, repository
  root with `<REPO>`, engine install root with `<UE_INSTALL>`, user profile with `<USER_HOME>`,
  and remaining drive-letter absolute paths with `<ABS_PATH>`. Fail if any evidence file still
  matches a local absolute path, user-profile path, temp root, or repository root.
- `summary.json` should include the detected engine version/build, sanitized command lines,
  release-tree file list with sizes and SHA-256, `.pak`/IoStore sizes and SHA-256, pak/IoStore
  parsed metadata, finding counts by rule and severity, gate exit codes, and explicit
  limitations. Do not hand-edit generated evidence files.
- The real-output gate passes only if: UAT succeeds; a non-empty real `.pak` exists and is
  scanned; IoStore files, if present, are scanned; `nrea scan` and the adapter complete without
  a fail-closed `NREA-PAK-009`/`NREA-IOSTORE-003` error (if a real format triggers fail-closed,
  record it as a blocker/format gap and do not report the archive clean); evidence is
  path-hygienic; and the packaged executable was not run.
- Record honestly that Shipping `.pak` entries may be compressed/encrypted and therefore
  content-uninspected (path rules only), and that IoStore support is metadata-only (`.ucas`
  chunk payloads are never read or decrypted). A real run validates parsing and path metadata,
  not protection or runtime behavior.

After a successful real run, update shared evidence indexes/status documents only as part of an
authorized follow-up task; this document records the current **NOT MEASURED** state.
