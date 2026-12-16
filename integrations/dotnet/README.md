# NREA .NET (MSBuild) integration

`Nrea.targets` adds opt-in MSBuild targets that call the `nrea` CLI on a
project's build output.

## Import

Add to a project file or `Directory.Build.targets`:

```xml
<Import Project="path/to/integrations/dotnet/Nrea.targets" />
```

Adjust the path relative to your project, for example:

```xml
<Import Project="..\..\integrations\dotnet\Nrea.targets" />
```

## Properties

| Property | Default | Meaning |
| --- | --- | --- |
| `NreaEnableScan` | `false` | When `true`, `NreaScan` runs automatically after `Build` |
| `NreaFailOnFindings` | `false` | When `true`, a non-zero exit from `nrea` fails the build; when `false`, findings are reported without failing |
| `NreaCli` | `nrea` | Path or command name of the NREA CLI (resolved from `PATH` by default) |
| `NreaReportDir` | `$(MSBuildProjectDirectory)/artifacts/nrea` | Folder for `scan.json` |

Example `Directory.Build.props`:

```xml
<Project>
  <PropertyGroup>
    <NreaEnableScan>true</NreaEnableScan>
    <NreaFailOnFindings>true</NreaFailOnFindings>
    <NreaCli>$(MSBuildThisFileDirectory)tools/nrea.exe</NreaCli>
  </PropertyGroup>
  <Import Project="$(MSBuildThisFileDirectory)integrations/dotnet/Nrea.targets" />
</Project>
```

Or pass properties on the command line:

```powershell
dotnet build -c Release -p:NreaEnableScan=true -p:NreaFailOnFindings=true
```

## Targets

### `NreaScan`

Runs after `Build` when `NreaEnableScan=true`:

```text
nrea scan "<TargetDir>." --json "<NreaReportDir>/scan.json"
```

The report directory is created automatically.

### `NreaVerify`

Runs functional verification against the build output:

```text
nrea verify "<TargetDir>."
```

Invoke it explicitly:

```powershell
dotnet msbuild -t:NreaVerify -p:Configuration=Release
```

Both targets pass `IgnoreExitCode=true` unless `NreaFailOnFindings=true`, so
normal builds are never broken by default. If the CLI is not installed, leave
`NreaEnableScan` at its default (`false`).
