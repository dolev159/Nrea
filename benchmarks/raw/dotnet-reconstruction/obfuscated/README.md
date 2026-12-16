# Decompiled .NET analysis artifact: obfuscated

Variant: Obfuscar-obfuscated build (`nrea harden --adapter dotnet-obfuscar`).
Description: Obfuscar-obfuscated release assembly decompiled with ILSpy CLI; symbol names and string literals may be renamed/encrypted.

- Target assembly: `Nrea.Demo.dll`
- Source artifact SHA-256: `511c79ae4265f7708421660fba444d49e73af51258f2cd3cba1fe70e7746f4ae`
- Decompiler: `ilspycmd` 11.3.0.10298 (ICSharpCode.Decompiler 11.3.0.10298, MIT)
- Command: `tools/.tools/ilspycmd/ilspycmd.cmd "<WORK>/obfuscated/Nrea.Demo.dll" > Decompiled.cs`
- Decompiled output file: `Decompiled.cs`

Prepared by `scripts/dotnet-reconstruct-prep.py` from the first-party synthetic fixture `fixtures/dotnet-demo/artifacts/release`. No real secrets are present.
See `metadata.json` for hashes, version details, and path-scrubbing information.

Note: this variant was processed by Obfuscar. Symbol names were renamed and string literals were encrypted, so some identifiers/strings in `Decompiled.cs` may be unreadable or not directly compilable C#.
