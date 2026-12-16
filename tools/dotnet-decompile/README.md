# .NET decompilation helper (ILSpy CLI)

This directory documents the local decompiler used by
`scripts/dotnet-reconstruct-prep.py` for the decompiler-assisted .NET
reconstruction benchmark. No decompiler binary is committed here; the tool is
installed into the gitignored `tools/.tools/` directory.

## Install (local tool)

```powershell
dotnet tool install ilspycmd --tool-path tools/.tools/ilspycmd
```

Observed package: `ilspycmd` 11.3.0.10298 (`ICSharpCode.Decompiler`
11.3.0.10298). The NuGet package declares the MIT license
(`<license type="expression">MIT</license>`) and is published by the ILSpy Team
(https://github.com/icsharpcode/ILSpy/).

## Usage

```powershell
tools/.tools/ilspycmd/ilspycmd.cmd --version
tools/.tools/ilspycmd/ilspycmd.cmd <assembly.dll>
```

`ilspycmd` writes decompiled C# to stdout when no `--outputdir` is given. The
prep script captures stdout, normalizes line endings to LF, writes UTF-8
without BOM, and scrubs personal/absolute paths before saving `Decompiled.cs`.

## Notes

- `tools/.tools/ilspycmd/ilspycmd.cmd` is a local dotnet-tool wrapper; on Windows
  invoking it by absolute path works from Python `subprocess` without a shell.
- Obfuscar-obfuscated assemblies may decompile to non-compilable C# identifiers
  (GUID-like/hyphenated names from the string-encryption stub); this is expected
  and documented in `docs/dotnet-reconstruction.md`.
