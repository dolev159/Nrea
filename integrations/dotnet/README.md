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
- Bounds and links: `nrea-manifest.json` reads are limited to 16 MiB and
  `nrea-manifest.sig.json` reads to 1 MiB; the artifact walk is limited to depth
  32, 20,000 files, 4 GiB total and 2 GiB per file; files are hashed in 1 MiB
  streaming chunks; and recorded issues are capped at 10,000. Exceeding the
  walk-depth, file-count or total-byte bound adds a `verification_incomplete`
  issue and an INCOMPLETE note and forces `Ok = false`; a per-file overflow is
  reported as an unreadable (`missing`) file. Symlinks/reparse points are never
  followed: a symlinked/reparse artifact root throws `IOException`; a
  symlinked/reparse manifest fails as `manifest_invalid`; a symlinked/reparse
  signature fails closed as `signature_invalid` (`SignaturePresent = true`,
  `SignatureVerified = false`, even when `requireSignature` is false); linked
  files/directories encountered by the walk are skipped (so a listed file
  replaced by a link is reported missing). Link checks run before opening/reading
  (there is no OS-level no-follow open), so a concurrent path swap between check
  and open remains a TOCTOU limitation.
- When `nrea-manifest.sig.json` is present: the development verifier requires the exact
  `schema_version` string `"1.0"`, even in integrity-only mode. The envelope is parsed strictly
  (duplicate keys/malformed JSON rejected, unknown fields ignored) and its
  `manifest_sha256` must match the **canonical manifest bytes** — the same
  bytes `nrea verify` checks and signs: `serde_json::to_string_pretty` of the
  manifest with `files` sorted by path (UTF-8 byte order), `file_count` and
  `total_bytes` recomputed, fixed field order (`schema_version`, `algorithm`,
  `file_count`, `total_bytes`, `files`; each file `path`, `size`, `sha256`),
  two-space indentation, serde_json-compatible escaping and a trailing newline.
  A reformatted, compact or reordered manifest therefore still verifies when
  its canonical form matches what was signed. `file_count` and `total_bytes`
  must agree with the entries (mismatches fail as `manifest_invalid`), matching
  `nrea verify`. `NreaVerifier.CanonicalManifestBytes` exposes the canonicalizer
  for tests/inspection.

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
- **Development migration:** `requireSignature: true` requires `SignatureTrusted == true`.
  An embedded-only valid signature reports `signature_untrusted`; no callback reports
  `signature_unverifiable`. Neither case passes. Pin the publisher independently
  and supply a verifier. For file integrity alone, omit the requirement and pin.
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
| `Issues` | List of `{ Kind, Path, Detail }` (`manifest_invalid`, `missing`, `modified`, `unexpected`, `signature_invalid`, `unsigned`, `signature_unverifiable`, `signature_untrusted`, `verification_incomplete`; capped at 10,000) |
| `Notes` | Informational notes (for example, signature present but not verified, or an INCOMPLETE walk) |

IO/usage errors (missing artifact directory, empty path, symlinked/reparse-point
artifact root) throw `ArgumentException` / `DirectoryNotFoundException` /
`IOException`; verification failures (including oversized manifest/signature,
reparse entries and walk truncation) are reported in the result.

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

The demo has no Ed25519 callback. It rejects `--require-signature` even for
an intact or reformatted signed artifact. In integrity-only mode the smoke test
checks that a valid signed artifact passes (exit `0`), reformatted /
reordered manifest still passes over canonical bytes (exit `0`), tampered
canonical manifest field fails (exit `1`), modified file fails (exit `1`),
unexpected file fails (exit `1`), and a trusted public key without an Ed25519
callback fails closed with `signature_unverifiable` (exit `1`).

`NreaVerifierSelfTest/` is a separate console self-test that links
`../NreaVerifier.cs` and runs end-to-end checks against real `nrea keygen` /
`nrea protect` output (including non-ASCII paths and UTF-8 byte sort order,
canonical bytes matching written manifest bytes, reformatted manifests
cross-checked with `nrea verify` (mismatched counts/totals rejected), canonical field tampering, wrong key, tampered
or malformed signature, path traversal/unsafe paths, modified/missing/unexpected
files, invalid manifest fields, unsigned behavior, oversized manifest/signature
rejection, linked/reparse directories, manifest/signature/artifact entries and
roots, bounded walk depth/file count and the 10,000-issue cap). The file-symlink
check skips gracefully on hosts where symlink creation is not permitted (for
example Windows without symlink privilege); reparse behavior is still exercised
via directory junctions where available, and a locked unexpected file is checked
to fail closed on Windows:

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

For a publisher gate, run the CLI on an already signed publish directory.
Set `NreaPublisherKey` to an independently provisioned public key file. The
callback-free demo cannot provide this gate.

```xml
<Target Name="NreaVerifyApp" AfterTargets="Publish">
  <Error Condition="'$(NreaPublisherKey)' == ''" Text="Set NreaPublisherKey to a trusted public key file." />
  <Exec Command="nrea verify &quot;$(PublishDir).&quot; --public-key &quot;$(NreaPublisherKey)&quot; --require-signature"
        IgnoreExitCode="false" />
</Target>
```

On Linux with the .NET 10 SDK, run `cargo test -p nrea-cli --test dotnet_verifier -- --nocapture`
to build the self-test in temporary storage and replay it against Cargo's binary.
