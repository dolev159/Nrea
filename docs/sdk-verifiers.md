# Application-side manifest verifier SDK (JavaScript, .NET, Java, Python)

NREA prepares a release directory with a deterministic `nrea-manifest.json` and,
when signed, `nrea-manifest.sig.json`. Apps can verify the directory at build
time or runtime without shelling out to the `nrea` CLI. This document records
the exact on-disk format and canonicalization (checked against the Rust
implementation), the trust model, and usage for the Java and Python verifiers
added on this branch, alongside the existing JavaScript and .NET verifiers.

| Language | Files | Ed25519 | Dependencies |
| --- | --- | --- | --- |
| JavaScript / Node 24+ | `integrations/javascript/verify-manifest.mjs` | Node `crypto` | none |
| .NET 8/10 | `integrations/dotnet/NreaVerifier.cs` (+ demo) | callback required (no built-in API) | none for integrity; app supplies Ed25519 |
| Java 21+ | `integrations/java/NreaManifestVerifier.java` | JDK `java.security` Ed25519 | none (JDK standard library) |
| Python 3.12+ | `integrations/python-verifier/verify_manifest.py` | `cryptography` | optional `cryptography>=41` |

## Manifest and signature format (verified from code)

Sources: `crates/nrea-core/src/model.rs`, `crates/nrea-integrity/src/manifest.rs`,
`crates/nrea-cli/src/main.rs`, `schemas/manifest.schema.json`, and a real
`nrea protect --sign-key` output inspected during development.

### `nrea-manifest.json`

Fields and fixed order (Rust struct `Manifest`):

```json
{
  "schema_version": "1.0",
  "algorithm": "sha256",
  "file_count": 2,
  "total_bytes": 11,
  "files": [
    {
      "path": "app.txt",
      "size": 10,
      "sha256": "<64 lowercase hex chars>"
    }
  ]
}
```

- `files` is sorted by `path` (Rust `String` ordering = UTF-8 byte order).
- `file_count` is the number of entries; `total_bytes` is the sum of `size`.
- Paths are relative, forward-slash paths. The verifiers reject absolute paths,
  drive letters/colons, backslashes, control characters, empty/`.`/`..`
  segments, trailing dots/spaces and Windows reserved device names.
- Root-level files whose name starts with `nrea-` are metadata and excluded
  from the file walk (`is_metadata_file`); a root `.git` directory is skipped.
- Symlinks/reparse points are not followed (matching `nrea-core` `walk`).

### Canonical bytes signed by NREA

`nrea-integrity::canonical_manifest_bytes` (used by `write_manifest` and
`sign_manifest`, and by `verify_directory` before verifying the signature):

1. Clone the manifest, sort `files` by `path`, recompute `file_count` and
   `total_bytes`.
2. Serialize with `serde_json::to_string_pretty` (2-space indentation, fixed
   struct field order above, `": "` after keys, strings escaped with serde_json
   rules: `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, `\u00xx` lowercase for other
   control characters, raw UTF-8 for non-ASCII).
3. Append one trailing newline `\n`.

`nrea protect` writes exactly these bytes to `nrea-manifest.json`, so for an
untouched NREA manifest, canonical bytes equal the raw manifest file bytes.

`nrea verify` parses the manifest and re-canonicalizes it before checking the
signature. The JavaScript (`verify-manifest.mjs`), Java and Python verifiers
implement the same canonicalizer and verify `manifest_sha256` and the Ed25519
signature over those canonical bytes. A manifest that was merely reformatted
(whitespace/key order changed, compact JSON), has `files` reordered, or has
`file_count`/`total_bytes` values that disagree with the entries still verifies
as long as its canonical form matches what was signed — canonicalization
recomputes `file_count`/`total_bytes` and sorts `files`. This was verified
against the real `nrea verify` binary: `nrea verify` accepts mismatched
`file_count`/`total_bytes` (they are parsed but not used for file checks or
canonical bytes) and ignores unknown extra fields (serde_json default). The
verifiers mirror that, while still requiring `file_count` and `total_bytes` to
be present non-negative integers. Changing any canonical field (`path`, `size`,
`sha256`, `schema_version`, `algorithm`, or the file set) changes the canonical
bytes and fails signature verification. Missing/invalid fields, duplicate JSON
keys and malformed JSON are rejected as `manifest_invalid`; entry `sha256`
values must be 64 lowercase hex characters per the manifest schema.

The existing .NET verifier (`NreaVerifier.cs`, not modified by this change) is
still raw-byte based: it compares `manifest_sha256` against the raw
`nrea-manifest.json` bytes and passes raw bytes to its Ed25519 callback, so
reformatted manifests are not canonicalized there. (Separately, `nrea attest`
binds its subject digest to the raw manifest file bytes; see
`docs/provenance.md`.)

### `nrea-manifest.sig.json`

```json
{
  "schema_version": "1.0",
  "algorithm": "ed25519",
  "public_key": "<64 lowercase hex chars = raw 32-byte Ed25519 verifying key>",
  "manifest_sha256": "<64 lowercase hex chars = SHA-256 of canonical manifest bytes>",
  "signature": "<128 lowercase hex chars = 64-byte Ed25519 signature over canonical manifest bytes>"
}
```

- The envelope itself is not signed; its fields are checked against the
  manifest bytes and the signature.
- `nrea keygen --out <private.json> --public-out <public.json>` writes a public
  key JSON `{ "schema_version": "1.0", "algorithm": "ed25519", "public_key": "<64 hex>" }`
  and a private key JSON (never ship or commit it). All verifiers accept either
  the 64-char hex public key or a path to a hex/JSON public key file.
- Ed25519 is deterministic and uses the raw 32-byte key; Java wraps it in the
  standard X.509 SubjectPublicKeyInfo DER prefix `302a300506032b6570032100`.

## Trust model

- **Integrity only without a trusted key.** A present signature is verified
  against the key embedded in `nrea-manifest.sig.json`. A valid result gives
  `signature_ok: true` and `signature_trusted: null` with a note. Anyone can run
  `nrea keygen` and sign a forged release with their own key.
- **Authenticity requires pinning the expected public key.** Supply the trusted
  key (`--public-key` / `--public-key-hex` or the programmatic argument) and
  `--require-signature`. A mismatch fails with `signature_trusted: false` and a
  `signature_invalid` issue.
- **Client-side checks are bypassable.** An app-side verifier runs inside code
  the user/attacker may control; patching the client can skip or disable it.
  Treat NREA as tamper evidence and a release gate, not as absolute protection.
  Keep authoritative logic, entitlements, secrets and server-side decisions on
  a server you control.
- **No revocation or transparency log.** There is no key revocation, expiry, or
  public log; key custody and rotation are the operator's responsibility.

## Usage

### Java (JDK 21+, zero dependencies)

```sh
# Single-file source launch (no build step)
java integrations/java/NreaManifestVerifier.java <artifact-dir> \
  --public-key-hex <64-hex> --require-signature

# Or compile once and run the class
javac -d out integrations/java/NreaManifestVerifier.java
java -cp out NreaManifestVerifier <artifact-dir> \
  --public-key /path/to/public-key.json --require-signature --json
```

Options: `--manifest <path>`, `--signature <path>` (detached overrides),
`--public-key <hex-or-json-file>`, `--public-key-hex <hex>`,
`--require-signature`, `--json`, `-h/--help`. Exit codes: `0` verified, `1`
verification failed, `2` usage/IO error.

Programmatic API:

```java
NreaManifestVerifier.Result r = NreaManifestVerifier.verifyArtifact(
    java.nio.file.Path.of("dist/release"),
    System.getenv("NREA_PUBLIC_KEY_HEX"),
    true);
```

`NreaManifestVerifier` is a single JDK-only file using `KeyFactory.getInstance("Ed25519")`
with an X.509 SPKI key built from the raw 32-byte key, `Signature.getInstance("Ed25519")`,
`MessageDigest.getInstance("SHA-256")`, a small strict bounded JSON parser, and
`java.nio.file` with `NOFOLLOW_LINKS`. See `integrations/java/README.md`.

### Python (Python 3.12+, `cryptography`)

```sh
python -m pip install -r integrations/python-verifier/requirements.txt
python integrations/python-verifier/verify_manifest.py <artifact-dir> \
  --public-key-hex <64-hex> --require-signature --json
```

Same options and exit codes as Java (`--manifest`, `--signature`,
`--public-key`, `--public-key-hex`, `--require-signature`, `--json`,
`-h/--help`). If a signature must be checked and `cryptography` is missing, the
API raises `VerifierDependencyError` and the CLI prints a clear error and exits
`2`; it never silently skips Ed25519. Unsigned integrity-only checks do not
need `cryptography`.

Programmatic API:

```python
from verify_manifest import verify_artifact

report = verify_artifact("dist/release", public_key="<hex-or-json-file>", require_signature=True)
```

See `integrations/python-verifier/README.md`.

### Existing JavaScript and .NET

```sh
node integrations/javascript/verify-manifest.mjs <artifact-dir> \
  --public-key <hex-or-json-file> --require-signature --json
```

```csharp
NreaVerificationResult r = NreaVerifier.VerifyManifest(
    artifactDir, trustedPublicKeyHex, requireSignature: true, ed25519Verifier: verifyEd25519);
```

See `integrations/javascript/README.md` and `integrations/dotnet/README.md`.
The JavaScript verifier now uses canonical manifest bytes (with a strict bounded
JSON parser rejecting duplicate keys and malformed fields) and exports
`canonicalManifestBytes` for tests/inspection. .NET 8/10 have no built-in
Ed25519 API; `NreaVerifier.cs` fails closed with `signature_unverifiable` if a
trusted key is supplied without a callback.

### Report fields (all verifiers)

`ok`, `manifest_present`, `manifest_ok`, `signature_present`, `signature_ok`,
`signature_trusted`, `files_expected`, `files_verified`, `files_missing`,
`files_modified`, `files_unexpected`, `issues` (`kind`, `path`, `detail`) and
`notes`. Issue kinds: `manifest_invalid`, `missing`, `modified`, `unexpected`,
`signature_invalid`, `unsigned` (plus `verification_incomplete` when the bounded
walk is truncated; `.NET` adds `signature_unverifiable`). Java/Python walk
bounds: depth 32, 20,000 files, 4 GiB total; manifest read limit 16 MiB;
signature read limit 1 MiB.

## Measured test results (2026-12-16 UTC, MEASURED on Windows)

Environment: Windows 10.0.19045 x64; `nrea 0.5.0` (`target/release/nrea.exe`);
OpenJDK/Temurin 21.0.10 (`javac 21.0.10`); Python 3.12.10; `cryptography`
48.0.1; Node v24.14.1; .NET SDK 10.0.300. Every fixture and keypair was
throwaway and created in a temporary directory, then removed. Raw sanitized
evidence is in `benchmarks/raw/sdk-verifiers/` (`summary.json`, `summary.txt`,
per-suite logs).

| Suite | Result | Count |
| --- | --- | --- |
| JavaScript (`node --test integrations/javascript/verify-manifest.test.mjs`) | PASS | 15 passed, 0 failed |
| .NET existing demo (`integrations/dotnet/NreaVerifierDemo/test-demo.ps1`) | PASS | 3 passed, 0 failed |
| Java new (`NreaVerifierSelfTest`) | PASS | 19 passed, 0 failed |
| Python new (`unittest`, 16 tests) | PASS | 16 passed, 0 failed |
| Cross-language CLI matrix (JS/Java/Python on shared signed fixture) | PASS | valid exit 0 + trusted true; tampered exit 1 + ok false for all 3 |

Coverage: the original 11 JavaScript tests remain (one adapted from
"trailing whitespace fails" to "tampered canonical field fails", since
reformatting is now accepted), plus regressions for reformatted/reordered
manifests verifying over canonical bytes (cross-checked against `nrea verify`),
mismatched `file_count`/`total_bytes` recomputation, missing/non-integer/negative
counts, duplicate JSON keys, float integers, uppercase sha256, malformed
signature envelope, and canonical bytes matching real `nrea protect` output
including non-ASCII paths and serde_json escaping. Java and Python suites cover
valid signed artifact including non-ASCII paths, canonical bytes equal written
manifest, trusted key as hex and JSON file, untrusted-key note,
modified/missing/unexpected files, ignored root `nrea-*` metadata, wrong key,
tampered signature, reformatted manifest still verifying over canonical bytes
(cross-checked against `nrea verify`), altered manifest failing, unsigned
artifact with/without `--require-signature`,
traversal/absolute/backslash/colon/reserved-name manifest entries rejected,
malformed manifest/signature JSON, unsupported algorithm, invalid trusted key,
detached manifest/signature overrides, CLI exit codes `0`/`1`/`2` and JSON
output; Python also tests the clear missing-`cryptography` error in API and CLI.
Java also tests single-file source launch. Evidence hygiene assertions run
inside the test script (no user/temp paths, no private key material, no long
hex strings).

## Limitations and notes

- **Not a third-party audit.** Results are local measurements on the machine
  above; other OS/JDK/Python/cryptography versions are not independently
  verified here.
- **Canonicalization parity scope.** `nrea verify`, JavaScript, Java and Python
  verify canonical manifest bytes. The existing .NET verifier is unchanged and
  remains raw-byte/callback based (reformatted manifests are not canonicalized
  there).
- **JavaScript numeric bound.** The JavaScript strict parser rejects manifest
  `file_count`, `total_bytes` and entry `size` values outside IEEE-754 safe
  integers (`Number.isSafeInteger`) and rejects duplicate keys/unpaired
  surrogates; NREA u64 values beyond 2^53 are not representable in JS numbers.
- **Strict paths.** JavaScript, Java and Python reject colons anywhere, trailing
  dots/spaces and Windows reserved names in manifest paths for cross-platform
  safety; manifests generated by NREA never contain such paths.
- **Unknown JSON fields** in the manifest or signature envelope are ignored
  (matching serde_json's default for unknown fields); duplicate JSON keys are
  rejected by the JavaScript/Java/Python strict parsers.
- **No provenance verification** in these app-side verifiers (only manifest
  files + signature); use `nrea verify --provenance` for `nrea-provenance.json`.
- **No protection of the verifier itself.** Client patching, key extraction
  from the client, or a compromised signing key are out of scope; use server
  authority where it matters.

## Reproduction

```powershell
# Full end-to-end matrix (uses target/release/nrea.exe; builds only if missing,
# into the existing target/ directory with lock retries; writes evidence)
powershell -ExecutionPolicy Bypass -File scripts/verifier-sdk-tests.ps1

# Individual suites
node --test integrations/javascript/verify-manifest.test.mjs
powershell -ExecutionPolicy Bypass -File integrations/dotnet/NreaVerifierDemo/test-demo.ps1
powershell -ExecutionPolicy Bypass -File integrations/java/test-verifier.ps1
python -m unittest -v integrations/python-verifier/test_verify_manifest.py
```

Manual smoke flow:

```sh
nrea keygen --out signing-key.json --public-out public-key.json
nrea protect ./release --output ./prepared --sign-key signing-key.json
nrea verify ./prepared --public-key public-key.json --require-signature
java integrations/java/NreaManifestVerifier.java ./prepared \
  --public-key public-key.json --require-signature
python integrations/python-verifier/verify_manifest.py ./prepared \
  --public-key public-key.json --require-signature
node integrations/javascript/verify-manifest.mjs ./prepared \
  --public-key public-key.json --require-signature
```
