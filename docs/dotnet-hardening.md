# .NET deployment/build hardening — measured on a first-party fixture

This document records real, measured deployment/build hardening of the synthetic
.NET fixture in `fixtures/dotnet-demo/`, beyond Obfuscar symbol renaming. All
numbers below are **MEASURED** on the recorded toolchain (2026-12-16, UTC); wall
clock timings vary with machine load. Raw evidence is under
`benchmarks/raw/dotnet-demo-hardening/` and the rendered dashboard is
`benchmarks/results/dotnet-demo-hardening-dashboard.html`.

The fixture is first-party synthetic code (`Nrea.Demo.csproj` + `Program.cs`)
and was **not modified**; every variant is produced by passing MSBuild
properties on the `dotnet publish` command line.

## Toolchain

| Component | Value |
| --- | --- |
| .NET SDK | `10.0.300` |
| NREA CLI | `nrea 0.2.0` |
| OS | Windows 10.0.19045 (x64) |
| Obfuscar | 3.0.2 (`tools/.tools/obfuscar/obfuscar.console.exe`) |
| Native AOT linker | Succeeded via the installed MSVC Build Tools; `cl.exe` was **not** on `PATH` (the .NET toolchain located the compiler automatically) |

`build-hardening.ps1` cleans and publishes into `fixtures/dotnet-demo/artifacts/hardened-*`
(git-ignored). The baseline is published by the existing `fixtures/dotnet-demo/build.ps1`
to `fixtures/dotnet-demo/artifacts/release`.

## Build commands and MSBuild properties

### Baseline (framework-dependent, PDB kept)

```powershell
dotnet publish -c Release -o artifacts/release --nologo
```

The fixture `.csproj` sets `SelfContained=false`, `DebugType=portable`,
`DebugSymbols=true`.

### (a) Framework-dependent single-file, no symbols/docs

```powershell
dotnet publish -c Release -o artifacts/hardened-singlefile --nologo `
  -p:PublishSingleFile=true `
  -p:DebugType=none `
  -p:DebugSymbols=false `
  -p:GenerateDocumentationFile=false
```

| Property | Rationale |
| --- | --- |
| `PublishSingleFile=true` | Bundles the app DLL, `deps.json` and `runtimeconfig.json` into `Nrea.Demo.exe`; no loose managed DLL remains in the publish directory. |
| `DebugType=none`, `DebugSymbols=false` | Stops emitting the portable PDB (removes source-level debug metadata from the release). |
| `GenerateDocumentationFile=false` | Ensures no XML documentation file is emitted. |

Still framework-dependent (`SelfContained=false`), so the target machine needs the
.NET 10 runtime. Result: 4 files, 178,201 bytes (exe 176,231 bytes), self-test PASS.

### (b) Self-contained single-file, trimmed (`TrimMode=partial`)

```powershell
dotnet publish -c Release -o artifacts/hardened-trimmed --nologo `
  -r win-x64 `
  -p:SelfContained=true `
  -p:PublishSingleFile=true `
  -p:PublishTrimmed=true `
  -p:TrimMode=partial `
  -p:DebugType=none `
  -p:DebugSymbols=false `
  -p:GenerateDocumentationFile=false
```

| Property | Rationale |
| --- | --- |
| `SelfContained=true` + `-r win-x64` | Required: the fixture sets `SelfContained=false`. Passing only `PublishTrimmed=true`/`TrimMode=partial` to a framework-dependent publish fails with `NETSDK1102: Optimizing assemblies for size is not supported for the selected publish configuration. Please ensure that you are publishing a self-contained app.` |
| `PublishTrimmed=true`, `TrimMode=partial` | Runs ILLink over trimmable assemblies. `partial` was used (conservative); the self-test passes. |
| `PublishSingleFile=true` | Produces one self-contained exe plus the copied fixture content files. |
| `DebugType=none`, `DebugSymbols=false`, `GenerateDocumentationFile=false` | No PDB/XML docs. |

Result: 4 files, 12,786,903 bytes (exe 12,784,933 bytes), self-test PASS. The
size grows because the .NET runtime is now bundled; trimming only reduces the
self-contained payload, not below the framework-dependent baseline.

### (c) Native AOT (`PublishAot=true`, stripped symbols)

```powershell
dotnet publish -c Release -o artifacts/hardened-aot --nologo `
  -r win-x64 `
  -p:SelfContained=true `
  -p:PublishAot=true `
  -p:StripSymbols=true `
  -p:DebugType=none `
  -p:DebugSymbols=false
```

| Property | Rationale |
| --- | --- |
| `SelfContained=true` + `-r win-x64` | Native AOT is self-contained and RID-specific. Without `SelfContained=true` (the fixture sets `false`), publish fails with `NETSDK1102`. |
| `PublishAot=true` | Compiles IL to native code ahead of time (ILCompiler); removes the managed IL assembly from the output. |
| `StripSymbols=true` | Strips native debug symbols from the produced executable. |
| `DebugType=none`, `DebugSymbols=false` | Avoids managed symbol emission. |

Result on this machine: 4 files, 1,035,698 bytes (exe 1,033,728 bytes), self-test PASS.

**Toolchain prerequisite / honesty note:** Native AOT requires the MSVC C++
linker and Windows SDK (`link.exe`/`cl.exe`); on a machine without them the
publish fails and `build-hardening.ps1` records the exact publish error and marks
the variant invalid (excluded from protection claims). Here it succeeded because
MSVC Build Tools were installed, even though `cl.exe` was not on `PATH`.
Restore also emitted NuGet warning `NU1903` for `Microsoft.DotNet.ILCompiler`
10.0.8 (known high-severity advisory GHSA-p3jp-9v83-76w9); this is the version
resolved by .NET SDK 10.0.300 and should be reviewed/updated before shipping.

### (d) Obfuscar on top of single-file output — compatibility probe

`nrea harden` with `--adapter dotnet-obfuscar` was attempted on the single-file
output (`fixtures/dotnet-demo/artifacts/hardened-singlefile`):

| Target | Command result | Compatible |
| --- | --- | --- |
| `Nrea.Demo.dll` | exit 2: `nrea: error: target not found in source artifact: Nrea.Demo.dll` | no |
| `Nrea.Demo.exe` | exit 2: `nrea: error: dotnet-obfuscar exited with code 1:` | no |

Reason: single-file publish bundles the managed assembly inside `Nrea.Demo.exe`
and leaves no standalone `.dll` for Obfuscar to rewrite. Obfuscar works on a
normal publish/staged directory (existing `dotnet-demo-obfuscated` evidence);
combining it with single-file would require obfuscating the assembly *before*
bundling, which this fixture script does not implement. Trimmed/AOT outputs have
the same limitation (no managed DLL; Native AOT has no IL to rewrite).

## Measured results

All variants ran `Nrea.Demo.exe --self-test` (24 checks) successfully 10/10 times
in `nrea benchmark`. File/byte counts are of the publish directory (exe plus the
copied synthetic content files `docs/dev-notes.md`,
`config/appsettings.Development.json`, `proprietary-rules.dat`).

| Variant | Publish | Self-test | Files | Bytes | Exe bytes | Median ms (min–max) | Peak memory kB | Valid |
| --- | --- | --- | ---: | ---: | ---: | --- | ---: | --- |
| baseline | 0 | PASS (24 checks) | 8 | 190,204 | 162,304 | 65 (59–82) | 16,400 | yes |
| single-file FDD | 0 | PASS (24 checks) | 4 | 178,201 | 176,231 | 60 (58–71) | 15,692 | yes |
| trimmed self-contained single-file | 0 | PASS (24 checks) | 4 | 12,786,903 | 12,784,933 | 88 (76–104) | 14,704 | yes |
| Native AOT | 0 | PASS (24 checks) | 4 | 1,035,698 | 1,033,728 | 35 (30–37) | 5,464 | yes |

Metadata exposure (`scripts/analyze-dotnet-metadata.py`, ASCII plaintext scan of
the assembly/exe bytes; baseline scans `Nrea.Demo.dll`, single-file/trimmed/AOT
scan `Nrea.Demo.exe`):

| Variant | Analyzed file | File bytes | Printable strings ≥4 | Known identifiers found | Identifier hits | Known constants found | Constant hits |
| --- | --- | ---: | ---: | --- | ---: | --- | ---: |
| baseline | `Nrea.Demo.dll` | 12,288 | 164 | 24/24 | 34 | `pro` | 1 |
| single-file FDD | `Nrea.Demo.exe` | 176,231 | 2,369 | 24/24 | 34 | `pro` | 12 |
| trimmed self-contained single-file | `Nrea.Demo.exe` | 12,784,933 | 154,509 | 24/24 | 259 | `enterprise`, `pro` | 385 |
| Native AOT | `Nrea.Demo.exe` | 1,033,728 | 12,799 | 9/24 (`ComputeQuote`, `Entitlements`, `Fingerprint`, `GetOption`, `Has`, `PricingEngine`, `Program`, `Quote`, `VolumeRateBps`) | 52 | `pro` | 2 |

Interpretation and caveats:

- Single-file (FDD) and trimmed outputs still contain the managed IL and **all
  24** known identifiers in plaintext; single-file is packaging/symbol removal,
  not obfuscation.
- Trimmed/self-contained hit counts are inflated by the bundled .NET runtime
  (154k printable strings) and substring matching (e.g. `Has`, `pro`); they are
  not evidence of more first-party exposure than baseline.
- Native AOT eliminates the managed IL and removes 15 of 24 plaintext
  identifiers, but **9 identifiers still appear** (native reflection/stack-trace
  metadata) and `pro` still appears. AOT is not obfuscation and not a secrecy
  boundary; string constants and native code remain inspectable.
- The analyzer is a coarse ASCII string scan, not a decompiler; absence of a
  plaintext name would not prove logic cannot be reconstructed.

## NREA pipeline checks

For each variant `nrea scan` ran on the raw publish output, then `nrea protect`
staged a protected copy (manifest) and `nrea verify` checked it. Raw scan results:
baseline 7 findings (1 high, 3 medium, 3 low); each hardened variant 6 findings
(1 high, 2 medium, 3 low) — the removed PDB resolves one finding, while the
synthetic exposed content files (`docs/dev-notes.md`,
`config/appsettings.Development.json`, `proprietary-rules.dat`) are still
present in the raw publish output. After `nrea protect` (which archives/removes
those files) all staged copies scan with 0 findings and `nrea verify` returns
`ok: true` (baseline: 4 files expected/verified; hardened variants: 1 file
expected/verified, manifest unsigned). The dashboard features the Native AOT
variant with `compare` baseline → AOT, `verify`, and `benchmark` attached.

## Honest limits

- Single-file, trimming, PDB removal and Native AOT are **deployment and
  compilation hardening**, not obfuscation or DRM. They do not make managed
  logic unreadable where IL remains (single-file and trimmed bundles still carry
  the IL assembly and all known names).
- Native AOT removes IL, but the executable is still a normal native binary:
  function names can survive in metadata, constants remain in the binary, and
  runtime behavior can be observed. It is also platform/RID-specific and needs
  the MSVC linker + Windows SDK at build time; without them it fails and must be
  excluded from claims.
- Trimming can break reflection/deserialization in real apps; here the synthetic
  self-test passes with `TrimMode=partial`, but real apps need their own
  functional tests. Trimmed self-contained output is much larger (12.8 MB) than
  the framework-dependent baseline (190 KB) because it bundles the runtime.
- Obfuscar (`dotnet-obfuscar`) is incompatible with the single-file output as
  tested; only the normal publish/staged directory is supported today.
- `nrea verify` checks the manifest written by `nrea protect`; it is not a
  signature/authenticity check unless `--sign-key` is used (manifests here are
  unsigned).
- Metadata counts are a coarse plaintext ASCII metric, not a measure of semantic
  recoverability. Timings/memory are measured on this machine and vary with load.
- No client-side technique gives absolute protection; keep secrets and
  authoritative logic server-side.

## Reproduction

From the repository root (PowerShell 5.1+):

```powershell
# 1. Build and measure baseline + single-file + trimmed + Native AOT variants,
#    run nrea scan/compare/protect/verify/benchmark/report, scrub paths, and write
#    benchmarks/raw/dotnet-demo-hardening/ + benchmarks/results/dotnet-demo-hardening-dashboard.html
powershell -ExecutionPolicy Bypass -File scripts\dotnet-hardening-e2e.ps1
```

Standalone variant build (records exact publish errors if a toolchain is missing):

```powershell
cd fixtures\dotnet-demo
powershell -ExecutionPolicy Bypass -File build-hardening.ps1
```

Manual checks:

```powershell
# Self-test of a variant
fixtures\dotnet-demo\artifacts\hardened-aot\Nrea.Demo.exe --self-test

# Metadata plaintext scan
python scripts\analyze-dotnet-metadata.py fixtures\dotnet-demo\artifacts\hardened-aot\Nrea.Demo.exe

# Benchmark (10 runs)
target\release\nrea.exe benchmark fixtures\dotnet-demo\artifacts\hardened-aot `
  --command "fixtures\dotnet-demo\artifacts\hardened-aot\Nrea.Demo.exe --self-test" `
  --runs 10 --json benchmarks\raw\dotnet-demo-hardening\benchmark-aot.json
```

Raw evidence files (under `benchmarks/raw/dotnet-demo-hardening/`):
`measurements.json` (summary of all variants + toolchain),
`build-variants.json` (publish logs/errors + Obfuscar compatibility probe),
`functional-*.txt`, `metadata-*.json`, `benchmark-*.json`, `scan-*.json`,
`scan-protected-*.json`, `protect-*.json`, `verify-*.json`, `compare-*.json`.
