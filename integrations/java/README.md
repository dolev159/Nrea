# NREA Java manifest verifier

`NreaManifestVerifier.java` is a zero-dependency, application-side verifier for
Java 21+ (JDK standard library only: `java.security` Ed25519, `MessageDigest`
SHA-256, `java.nio.file`). It verifies a prepared artifact directory containing
`nrea-manifest.json` and, when present, `nrea-manifest.sig.json`.

## What it verifies

- `nrea-manifest.json` is present, parseable, and uses `schema_version` `"1.0"`
  and `algorithm` `"sha256"`, with `file_count`, `total_bytes` and a `files`
  array of `{ path, size, sha256 }` records.
- Manifest paths are relative, forward-slash, and safe: absolute paths, drive
  letters/colons, backslashes, control characters, `.` / `..` segments, trailing
  dots/spaces and Windows reserved names are rejected as `manifest_invalid`.
  Duplicate entries are rejected.
- Every listed file exists, matches its recorded size and SHA-256, and no
  unexpected files are present. Root-level `nrea-*` metadata files are ignored
  and a root `.git` directory is skipped. Symlinks/reparse points are never
  followed; the walk is bounded (depth 32, 20,000 files, 4 GiB total).
- When `nrea-manifest.sig.json` is present: the development verifier requires the exact
  `schema_version` string `"1.0"`. `algorithm` is `ed25519`, all hex
  fields have the right length, `manifest_sha256` matches the SHA-256 of the
  **canonical manifest bytes**, and the Ed25519 signature over those bytes
  verifies with the embedded public key (and matches the trusted key when one
  is supplied).

### Canonical manifest bytes

Verified against `crates/nrea-integrity/src/manifest.rs`
(`canonical_manifest_bytes` / `sign_manifest` / `verify_manifest_bytes`): NREA
signs the `serde_json::to_string_pretty` serialization of the manifest struct,
with `files` sorted by path (UTF-8 byte order), `file_count` and `total_bytes`
recomputed, fixed field order (`schema_version`, `algorithm`, `file_count`,
`total_bytes`, `files`; each record `path`, `size`, `sha256`), two-space
indentation and a trailing newline. The manifest file written by `nrea protect`
is exactly those bytes, so for untouched manifests canonical bytes equal raw
file bytes. If the manifest is merely reformatted (whitespace/key order), this
verifier still verifies the signature over the canonical bytes, matching
`nrea verify`. The JavaScript, .NET, Java and Python verifiers all verify canonical manifest bytes consistently
and reject mismatched `file_count`/`total_bytes` as `manifest_invalid`.

## CLI usage

```sh
java integrations/java/NreaManifestVerifier.java <artifact-dir> \
  [--manifest <path>] [--signature <path>] \
  [--public-key <hex-or-json-file>] [--public-key-hex <hex>] \
  [--require-signature] [--json]
```

| Option | Description |
|---|---|
| `--manifest <path>` | Manifest file (default: `<artifact-dir>/nrea-manifest.json`) |
| `--signature <path>` | Detached signature envelope (default: `<artifact-dir>/nrea-manifest.sig.json`) |
| `--public-key <spec>` | Trusted Ed25519 public key: 64-char hex, or path to a hex or JSON (`public_key`) key file |
| `--public-key-hex <hex>` | Trusted Ed25519 public key as 64-char hex |
| `--require-signature` | Require a valid signature and a trusted public key (development checkout) |
| `--json` | Print the verification report as JSON |
| `-h`, `--help` | Show help |

Exit codes: `0` verified, `1` verification failed, `2` usage or IO error.
Without `--public-key`/`--public-key-hex`, a valid signature is reported as
`signature_ok: true` but `signature_trusted: null` (integrity, not authenticity).
On development builds, `--require-signature` or `requireSignature=true` now
rejects this embedded-only case with `signature_untrusted`. Pin the expected
public key from a trusted channel. Omit the requirement for integrity only.

## Programmatic use

```java
import java.nio.file.Path;

NreaManifestVerifier.Result result = NreaManifestVerifier.verifyArtifact(
    Path.of("dist/release"),
    System.getenv("NREA_PUBLIC_KEY_HEX"), // hex or path to JSON key file; may be null
    true);                                 // requireSignature
if (!result.ok) {
    for (NreaManifestVerifier.Issue issue : result.issues) {
        System.err.println(issue.kind + " " + issue.path + ": " + issue.detail);
    }
}
```

`verifyArtifact(Path artifactDir, Path manifestOverride, Path signatureOverride,
String publicKeySpec, boolean requireSignature)` is also available for detached
manifests/signatures. IO/setup problems (missing artifact directory, symlink
root) throw `IOException`; verification failures are reported in `Result`.

Report fields mirror `nrea verify` / the JavaScript verifier: `ok`,
`manifest_present`, `manifest_ok`, `signature_present`, `signature_ok`,
`signature_trusted`, `files_expected`, `files_verified`, `files_missing`,
`files_modified`, `files_unexpected`, `issues` (`kind`, `path`, `detail`) and
`notes`.

## Tests

On Linux, `cargo test -p nrea-cli --test java_audit java_verifies_rust_signed_release -- --nocapture`
compiles the SDK and runs its self-test against Cargo's own CLI binary. Use a full
JDK with matching `java` and `javac` on PATH. The test also exercises source launch.
It reports no measurement locally without a compatible compiler (javac 17 or newer);
Linux GitHub Actions requires the compiler. Use JDK 21+ for the supported profile.

```powershell
powershell -ExecutionPolicy Bypass -File integrations/java/test-verifier.ps1
```

The wrapper compiles both Java files into a temporary directory (no build
output in the repo) and runs `NreaVerifierSelfTest` against the real release
`nrea` binary (`target/release/nrea.exe`, `target/release/nrea`, or
`$env:NREA_BIN`). The self-test creates throwaway keys and a signed fixture in a
temp directory and covers: valid signed artifact (including non-ASCII paths and
canonicalization), untrusted key note, modified/missing/unexpected files,
ignored root `nrea-*` metadata, wrong key, tampered signature, reformatted
manifest still verifying over canonical bytes (cross-checked with
`nrea verify`), mismatched counts/totals rejected, semantically altered manifest, unsigned artifact,
traversal/unsafe paths, malformed manifest/signature, unsupported algorithm,
invalid trusted key, detached manifest/signature overrides, and CLI exit codes
`0`/`1`/`2`.

## Trust model and limitations

- Anyone can generate a new NREA keypair and re-sign a forged artifact. The
  signature only proves consistency with the embedded key; **authenticity
  requires pinning the expected public key** (`--public-key` /
  `--public-key-hex` or the programmatic argument) and `--require-signature`.
- Application-side checks run inside the app and can be bypassed by patching
  the client; use NREA as tamper evidence, not as a substitute for server-side
  authority or secrets.
- Ed25519 support requires JDK 15+ (verified on JDK 21). No external
  dependencies.
