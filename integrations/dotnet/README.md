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
  and `algorithm` `"sha256"`. Parsing is strict: duplicate JSON keys,
  missing/wrong-type fields, non-integer/negative/float counts, invalid hex and
  malformed JSON (including UTF-8 BOM and unpaired surrogates) are rejected as
  `manifest_invalid`; unknown extra fields are ignored like `serde_json`.
- Manifest entry paths must be relative, forward-slash paths; absolute paths,
  drive letters/colons, backslashes, control characters, `.` / `..` segments,
  trailing dots/spaces, Windows reserved device names and duplicate entries are
  rejected as `manifest_invalid`.
- Every listed file exists, matches its recorded size and SHA-256, and no
  unexpected files are present. Root-level `nrea-*` metadata files are ignored.
- When `nrea-manifest.sig.json` is present: the envelope is parsed strictly
  (duplicate keys/malformed JSON rejected, unknown fields ignored) and its
  `manifest_sha256` must match the **canonical manifest bytes** — the same
  bytes `nrea verify` checks and signs: `serde_json::to_string_pretty` of the
  manifest with `files` sorted by path (UTF-8 byte order), `file_count` and
  `total_bytes` recomputed, fixed field order (`schema_version`, `algorithm`,
  `file_count`, `total_bytes`, `files`; each file `path`, `size`, `sha256`),
  two-space indentation, serde_json-compatible escaping and a trailing newline.
  A reformatted, compact or reordered manifest therefore still verifies when
  its canonical form matches what was signed. `NreaVerifier.CanonicalManifestBytes`
  exposes the canonicalizer for tests/inspection.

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
  `message` is the **canonical manifest bytes** (not the raw
  `nrea-manifest.json` file bytes; see above). If a trusted key is supplied
  without a callback, verification fails closed with a `signature_unverifiable`
  issue (`Ok = false`, `SignatureTrusted = false`).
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

// Integrity + authenticity (callback supplied by the app).
// `message` is the canonical manifest bytes (same bytes nrea verify signs).
Func<byte[], byte[], byte[], bool> verifyEd25519 = (publicKey, message, signature) =>
    /* true only if Ed25519 signature over message verifies with publicKey */ false;

result = NreaVerifier.VerifyManifest(
    artifactDir,
    trustedPublicKeyHex: Environment.GetEnvironmentVariable("NREA_PUBLIC_KEY"),
    requireSignature: true,
    ed25519Verifier: verifyEd25519);

// Optional: inspect canonical manifest bytes directly (throws FormatException if invalid).
byte[] canonical = NreaVerifier.CanonicalManifestBytes(
    System.IO.File.ReadAllBytes(System.IO.Path.Combine(artifactDir, "nrea-manifest.json")));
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

It checks six cases: valid signed artifact passes (exit `0`), reformatted /
reordered manifest still passes over canonical bytes (exit `0`), tampered
canonical manifest field fails (exit `1`), modified file fails (exit `1`),
unexpected file fails (exit `1`), and a trusted public key without an Ed25519
callback fails closed with `signature_unverifiable` (exit `1`).

`NreaVerifierSelfTest/` is a separate console self-test that links
`../NreaVerifier.cs` and runs 15 end-to-end checks against real `nrea keygen` /
`nrea protect` output (including non-ASCII paths and UTF-8 byte sort order,
canonical bytes matching written manifest bytes, reformatted manifests
cross-checked with `nrea verify`, canonical field tampering, wrong key, tampered
or malformed signature, path traversal/unsafe paths, modified/missing/unexpected
files, invalid manifest fields and unsigned behavior):

```powershell
dotnet run --project integrations/dotnet/NreaVerifierSelfTest -c Release -- target/release/nrea.exe
```

Because .NET has no built-in Ed25519 API, the self-test includes a test-only
RFC 8032 Ed25519 verifier (`TestEd25519.cs`, BigInteger, not constant-time, not
for production) solely to exercise the `ed25519Verifier` callback end-to-end.
`NreaVerifier.cs` itself does not implement or fake Ed25519. The full
`scripts/verifier-sdk-tests.ps1` suite runs both the demo smoke test and this
self-test.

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
