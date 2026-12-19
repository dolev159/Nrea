# .NET release validation

Status: **Supported** for directory scanning of publish output, optional MSBuild targets in `integrations/dotnet/`, and the app-side verifier. This sample is a synthetic layout because the .NET SDK is not required to run the CLI checks.

## What NREA inspects

- `*.pdb`, `appsettings.Development.json`, shipped `.cs`, and internal notes
- Missing integrity manifests
- Optional `nrea harden --adapter dotnet-obfuscar` when Obfuscar is installed

NREA does not rewrite IL by itself. Native AOT and trimming are build settings, not NREA virtualization.

## Sample

```bash
bash examples/dotnet/validate.sh
```

MEASURED on Linux, `nrea 1.2.0`: **5 → 0** findings.

## Remediation

1. `dotnet publish -c Release` without copying PDBs into the public folder.
2. Remove `appsettings.Development.json` from the publish directory.
3. Run `NreaScan` / `NreaVerify` from `integrations/dotnet/Nrea.targets` in CI.
