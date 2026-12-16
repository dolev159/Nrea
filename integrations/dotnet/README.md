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

---

# Application-side verifier (`NreaVerifier.cs`)

`NreaVerifier.cs` is a dependency-free C# class (namespace `Nrea.Verifier`) for
.NET 8 / .NET 10 apps that want to verify an artifact directory at runtime or
build time without shelling out to the `nrea` CLI. It uses only
`System.Security.Cryptography.SHA256` and `System.Text.Json`.

## What it verifies

- `nrea-manifest.json` is present, parseable, and uses `schema_version` `"1.0"`
  and `algorithm` `"sha256"`.
- Manifest entry paths must be relative, forward-slash paths; absolute paths,
  drive letters, backslashes, `.` / `..` segments and duplicate entries are
  rejected as `manifest_invalid`.
- Every listed file exists, matches its recorded size and SHA-256, and no
  unexpected files are present. Root-level `nrea-*` metadata files are ignored.
- When `nrea-manifest.sig.json` is present: the envelope is parsed and its
  `manifest_sha256` must match the raw manifest file bytes.

## Ed25519 signature caveat (read this)

.NET 8 and .NET 10 do **not** expose a public Ed25519 verification API in
`System.Security.Cryptography` (checked by reflection on `net10.0`: no
`Ed25519` type exists in the assembly). This class therefore does **not** fake
signature verification.

- **Integrity only:** `NreaVerifier.VerifyManifest(dir)` returns `Ok = true` when
  every file matches the manifest. A present signature file is recorded
  (`SignaturePresent = true`), but `SignatureVerified` stays `null` and a note
  explains that Ed25519 was not checked. `Ok` here does **not** prove who
  produced the manifest.
- **Authenticity:** pass `trustedPublicKeyHex` (64-char hex) **and** an
  `ed25519Verifier` callback backed by a real Ed25519 implementation (for
  example the `NSec.Cryptography` NuGet package, libsodium, or a platform
  library). The callback signature is
  `(byte[] publicKey32, byte[] message, byte[] signature64) => bool`, where
  `message` is the raw `nrea-manifest.json` file bytes. If a trusted key is
  supplied without a callback, verification fails closed with a
  `signature_unverifiable` issue (`Ok = false`, `SignatureTrusted = false`).
- **No callback available?** Verify signatures with the `nrea` CLI
  (`nrea verify <dir> --public-key <pub.json> --require-signature`) or with the
  JavaScript verifier (`integrations/javascript/verify-manifest.mjs`), which
  uses Node's built-in Ed25519 support.

## API

```csharp
using Nrea.Verifier;

// Integrity-only verification
NreaVerificationResult result = NreaVerifier.VerifyManifest(artifactDir);
if (!result.Ok) { /* inspect result.Issues */ }

// Integrity + authenticity (callback supplied by the app)
Func<byte[], byte[], byte[], bool> verifyEd25519 = (publicKey, message, signature) =>
    /* true only if Ed25519 signature over message verifies with publicKey */ false;

result = NreaVerifier.VerifyManifest(
    artifactDir,
    trustedPublicKeyHex: Environment.GetEnvironmentVariable("NREA_PUBLIC_KEY"),
    requireSignature: true,
    ed25519Verifier: verifyEd25519);
```

`VerifyManifest(string artifactDir, string? trustedPublicKeyHex = null, bool requireSignature = false, Func<byte[], byte[], byte[], bool>? ed25519Verifier = null)` returns `NreaVerificationResult`:

| Field | Meaning |
|---|---|
| `Ok` | All requested checks passed |
| `ManifestPresent`, `ManifestOk` | Manifest existence and structural validity |
| `SignaturePresent` | `nrea-manifest.sig.json` exists |
| `SignatureVerified` | `null` when not evaluated, otherwise callback result |
| `SignatureTrusted` | `null` when no trusted key was supplied; `true` only when the signature was verified with the callback and the embedded key matches the trusted key; `false` on mismatch, invalid signature, or unavailable verification |
| `FilesExpected`, `FilesVerified`, `FilesMissing`, `FilesModified`, `FilesUnexpected` | File counters |
| `Issues` | List of `{ Kind, Path, Detail }` (`manifest_invalid`, `missing`, `modified`, `unexpected`, `signature_invalid`, `unsigned`, `signature_unverifiable`) |
| `Notes` | Informational notes (for example, signature present but not verified) |

IO/usage errors (missing artifact directory, empty path) throw
`ArgumentException` / `DirectoryNotFoundException`; verification failures are
reported in the result.

Example NSec callback (not referenced by this repo; add the package to your own
app if you choose it):

```csharp
using NSec.Cryptography;

static bool VerifyEd25519(byte[] publicKey, byte[] message, byte[] signature)
{
    var algorithm = SignatureAlgorithm.Ed25519;
    if (!PublicKey.TryImport(algorithm, publicKey, KeyBlobFormat.RawPublicKey, out var key))
        return false;
    return algorithm.Verify(key, message, signature);
}
```

## Demo and test

`NreaVerifierDemo/` is a small console app that links `../NreaVerifier.cs`:

```sh
dotnet run --project integrations/dotnet/NreaVerifierDemo -- <artifact-dir> [--require-signature] [--json]
```

`NreaVerifierDemo/.gitignore` excludes `bin/` and `obj/`. Run the smoke test
(uses the real `nrea` CLI to generate a signed artifact in a temp directory;
skips if `target/release/nrea.exe` is not built):

```powershell
powershell -ExecutionPolicy Bypass -File integrations/dotnet/NreaVerifierDemo/test-demo.ps1
```

It checks: valid artifact passes (exit `0`), modified file fails (exit `1`),
and unexpected file fails (exit `1`).

### Optional MSBuild target for the app-side verifier

The existing `NreaScan` / `NreaVerify` targets call the CLI. If you want a build
gate that uses the app-side C# verifier instead, add a target in your own
project (not required by this integration):

```xml
<Target Name="NreaVerifyApp" AfterTargets="Publish">
  <Exec Command="dotnet run --project &quot;$(MSBuildThisFileDirectory)integrations/dotnet/NreaVerifierDemo&quot; -c Release -- &quot;$(PublishDir).&quot; --require-signature"
        IgnoreExitCode="false" />
</Target>
```

Adjust the project path and `IgnoreExitCode` to your needs.
