# Application-side manifest verifier SDK (JavaScript, .NET, Java, Python)

NREA prepares a release directory with a deterministic `nrea-manifest.json` and,
when signed, `nrea-manifest.sig.json`. Apps can verify the directory at build
time or runtime without shelling out to the `nrea` CLI. This document records
the exact on-disk format and canonicalization (checked against the Rust
implementation), the trust model, and usage for the JavaScript, .NET, Java and
Python verifiers. All four app-side verifiers verify the canonical manifest
bytes the same way `nrea verify` does.

| Language | Files | Ed25519 | Dependencies |
| --- | --- | --- | --- |
| JavaScript / Node 24+ | `integrations/javascript/verify-manifest.mjs` | Node `crypto` | none |
| .NET 8/10 | `integrations/dotnet/NreaVerifier.cs` (+ demo and self-test) | callback required (no built-in API) | none for integrity; app supplies Ed25519 |
| Java 21+ | `integrations/java/NreaManifestVerifier.java` | JDK `java.security` Ed25519 | none (JDK standard library) |
| Python 3.12+ | `integrations/python-verifier/verify_manifest.py` | `cryptography` | optional `cryptography>=41` |

The development [Go strict profile](../integrations/go-verifier/README.md) is separate: it requires an external pin and exact metadata bytes rather than accepting reformatted JSON. The four-verifier comparison below does not cover it.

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
- Symlinks/reparse points are never followed. Linked/reparse files and
  directories encountered by the walk are skipped (so a listed file replaced by
  a link is reported missing). A symlinked/reparse `nrea-manifest.json` fails as
  `manifest_invalid` in all four verifiers; a symlinked/reparse
  `nrea-manifest.sig.json` fails closed as `signature_invalid` in Java, Python
  and .NET, while the JS verifier treats a non-regular signature file as absent
  (so `--require-signature` fails with `unsigned`; without it JS records an
  integrity-only note). Java, Python and .NET reject a symlinked/reparse artifact
  root with an IO error; JS resolves the root via `statSync`. Link checks happen
  before opening/reading (Java also passes `NOFOLLOW_LINKS` to its open calls),
  leaving a check-then-open TOCTOU window, most notably in JS, Python and .NET.
- Bounds: JS limits the manifest to 16 MiB, signature to 64 KiB, walk to 100,000
  files, 2 GiB per file and 16 GiB total, hashes files in 1 MiB streaming chunks,
  caps recorded issues at 10,000 and has no walk-depth cap (an over-limit walk
  becomes `manifest_invalid`). Java, Python and .NET limit the manifest to
  16 MiB, signature to 1 MiB, walk depth to 32, files to 20,000, total bytes to
  4 GiB and recorded issues to 10,000, and stream file hashing; .NET also
  enforces a 2 GiB per-file bound and hashes in 1 MiB chunks. Exceeding the
  walk/total bounds in Java, Python or .NET adds a `verification_incomplete`
  issue and INCOMPLETE note and forces `ok = false`.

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

`nrea verify` parses the manifest, validates its semantic fields, and
re-canonicalizes it before checking the signature. The JavaScript
(`verify-manifest.mjs`), .NET (`NreaVerifier.cs`), Java and Python verifiers
implement the same validation and canonicalizer and verify `manifest_sha256`
and the Ed25519 signature over those canonical bytes. A manifest that was
merely reformatted (whitespace/key order changed, compact JSON) or has `files`
reordered still verifies when its canonical form matches what was signed —
canonicalization sorts `files` and recomputes counts for the signed bytes after
validation. However, `file_count` and `total_bytes` must be present
non-negative integers that agree with the entries (and must not overflow the
u64/integer range); mismatches are rejected as `manifest_invalid` by
`nrea verify` and by all four verifiers, while `nrea attest` exits with an
error before signing. Unsafe or non-canonical manifest paths are likewise
rejected (`manifest_invalid` in `verify` and the SDKs; pre-sign error in
`attest`). Unknown extra fields are
ignored (serde_json default). Changing any canonical field (`path`, `size`,
`sha256`, `schema_version`, `algorithm`, or the file set) changes the canonical
bytes and fails signature verification. Missing/invalid fields, duplicate JSON
keys, duplicate manifest entries and malformed JSON are rejected as
`manifest_invalid`; entry `sha256` values must be 64 hex characters per the
manifest schema (JavaScript requires lowercase; .NET, Java and Python accept
either case and canonicalize using the original string). All four SDKs reject
ASCII C0/DEL and Unicode C1 control characters (U+0080-U+009F) in paths,
matching Rust `validate_rel`.

The .NET verifier parses with `System.Text.Json` plus a strict validation pass
(rejecting duplicate object keys, missing/wrong-type fields, non-integer or
negative counts, floats/exponents in integer fields, UTF-8 BOM, unpaired
surrogates, invalid UTF-8 and trailing data; unknown fields are ignored), sorts
files by UTF-8 byte order (not UTF-16 ordinal order), and serializes with
serde_json-compatible escaping (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`,
lowercase `\u00xx` for other control characters, raw UTF-8 for non-ASCII). It
passes canonical bytes — not the raw `nrea-manifest.json` file bytes — to the
`ed25519Verifier` callback, and exposes `NreaVerifier.CanonicalManifestBytes`
for tests/inspection. (Separately, `nrea attest` binds its subject digest to the
raw manifest file bytes; see `docs/provenance.md`.)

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
  manifest bytes and the signature. On the development branch, Rust, JavaScript and
  Python require signature `schema_version` to be exactly `"1.0"`. A valid signature
  does not authorize interpreting an unknown envelope format.
- Replay the fixed public test vector with `cargo test -p nrea-integrity --test signature_contract`
  and `python scripts/test_archive_contract.py` (requires Node and Python `cryptography`).
  The fixture key identifies test data only; never trust it for releases.
- `nrea keygen --out <private.json> --public-out <public.json>` writes a public
  key JSON `{ "schema_version": "1.0", "algorithm": "ed25519", "public_key": "<64 hex>" }`
  and a private key JSON (never ship or commit it). All verifiers accept either
  the 64-char hex public key or a path to a hex/JSON public key file.
- Ed25519 is deterministic and uses the raw 32-byte key; Java wraps it in the
  standard X.509 SubjectPublicKeyInfo DER prefix `302a300506032b6570032100`.

## Trust model

**Migration for Node and Python (development checkout):** `--require-signature`,
`requireSignature: true` and `require_signature=True` now require an independently
supplied trusted key, matching Rust. Previously the SDKs accepted a valid embedded
signature alone in required mode. That case now returns `ok: false`,
`signature_ok: true`, `signature_trusted: null` and `signature_untrusted` (CLI exit
`1`). Supply `--public-key` from a trusted channel; do not copy the embedded key.
For an integrity-only check omit the requirement. This change does not modify
Java or .NET. Replay the signed and unsigned cases with `python scripts/test_sdk_counts.py`.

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

### JavaScript and .NET

```sh
node integrations/javascript/verify-manifest.mjs <artifact-dir> \
  --public-key <hex-or-json-file> --require-signature --json
```

```csharp
// ed25519Verifier receives (publicKey32, canonicalManifestBytes, signature64).
NreaVerificationResult r = NreaVerifier.VerifyManifest(
    artifactDir, trustedPublicKeyHex, requireSignature: true, ed25519Verifier: verifyEd25519);

// Optional: inspect the canonical manifest bytes directly (throws FormatException if invalid).
byte[] canonical = NreaVerifier.CanonicalManifestBytes(
    System.IO.File.ReadAllBytes(System.IO.Path.Combine(artifactDir, "nrea-manifest.json")));
```

See `integrations/javascript/README.md` and `integrations/dotnet/README.md`.
The JavaScript verifier uses canonical manifest bytes (with a strict bounded
JSON parser rejecting duplicate keys and malformed fields) and exports
`canonicalManifestBytes` for tests/inspection. The .NET verifier also uses
canonical manifest bytes and exports `CanonicalManifestBytes`; its callback
receives canonical bytes, and its existing `VerifyManifest` signature and result
fields are unchanged. .NET 8/10 have no built-in Ed25519 API; `NreaVerifier.cs`
fails closed with `signature_unverifiable` if a trusted key is supplied without
a callback.

### Report fields (all verifiers)

`ok`, `manifest_present`, `manifest_ok`, `signature_present`, `signature_ok`,
`signature_trusted`, `files_expected`, `files_verified`, `files_missing`,
`files_modified`, `files_unexpected`, `issues` (`kind`, `path`, `detail`) and
`notes`. Issue kinds: `manifest_invalid`, `missing`, `modified`, `unexpected`,
`signature_invalid`, `unsigned` (plus `verification_incomplete` when the bounded
walk/total is truncated; `.NET` adds `signature_unverifiable`). Java/Python/.NET
bounds: manifest read limit 16 MiB, signature read limit 1 MiB, walk depth 32,
20,000 files, 4 GiB total, 10,000 recorded issues; .NET also enforces 2 GiB per
file. JS bounds differ as listed above.

## Measured test results (2026-12-17 UTC, MEASURED on Windows)

Environment: Windows 10.0.19045 x64; `nrea 0.8.0` (`target/release/nrea.exe`);
OpenJDK/Temurin 21.0.10 (`javac 21.0.10`); Python 3.12.10; `cryptography`
48.0.1; Node v24.14.1; .NET SDK 10.0.300. Every fixture and keypair was
throwaway and created in a temporary directory, then removed. Raw sanitized
evidence is in `benchmarks/raw/sdk-verifiers/` (`summary.json`, `summary.txt`,
per-suite logs, including `dotnet-selftest.log`); `summary.json` records
`generated_utc` (`2026-12-17T06:18:41Z`), overall `PASS` (including the R10-2 .NET bounds/symlink
self-test updates, R11-1 locked/unexpected-file regression, R12-1 unreadable-subdirectory
fail-closed regression, R14-5 path-redaction test and cycle-39 count/total strictness).

| Suite | Result | Count |
| --- | --- | --- |
| JavaScript (`node --test integrations/javascript/verify-manifest.test.mjs`) | PASS | 18 passed, 0 failed, 1 skipped (file symlink EPERM on Windows) |
| .NET demo (`integrations/dotnet/NreaVerifierDemo/test-demo.ps1`) | PASS | 6 passed, 0 failed |
| .NET self-test (`integrations/dotnet/NreaVerifierSelfTest`) | PASS | 22 passed, 0 failed, 1 skipped (file symlink privilege unavailable on Windows; directory-junction reparse, locked-unexpected-file, unreadable-subdirectory and issue-detail path-redaction tests passed) |
| Java (`NreaVerifierSelfTest`) | PASS | 20 passed, 0 failed |
| Python (`unittest`, 17 tests) | PASS | 17 passed, 0 failed |
| Cross-language CLI matrix (JS/Java/Python on shared signed fixture) | PASS | 3/3: valid exit 0 + trusted true; tampered exit 1 + ok false |

Coverage: the original 11 JavaScript tests remain (one adapted from
"trailing whitespace fails" to "tampered canonical field fails", since
reformatting is now accepted), plus regressions for reformatted/reordered
manifests verifying over canonical bytes (cross-checked against `nrea verify`),
mismatched `file_count`/`total_bytes` rejection, missing/non-integer/negative
counts, duplicate JSON keys, float integers, uppercase sha256, malformed
signature envelope, canonical bytes matching real `nrea protect` output
including non-ASCII paths and serde_json escaping, oversized manifest/signature
rejection, bounded per-file hashing, linked-directory skipping, and (where file
symlinks are permitted) symlinked manifest/signature/artifact rejection. The .NET demo suite covers
valid signed artifact, reformatted/reordered manifest verifying over canonical
bytes, tampered canonical manifest field failing, tampered file, unexpected
file, and trusted key without callback failing closed. The .NET self-test uses
a test-only RFC 8032 Ed25519 verifier (BigInteger, not constant-time, not part
of `NreaVerifier.cs`) to exercise the callback end-to-end: valid signed artifact
from real `nrea protect` output (including non-ASCII `é`, U+E000 and emoji paths
and UTF-8 byte sort order) with callback canonical bytes byte-identical to the
written manifest and `CanonicalManifestBytes` matching it; untrusted-key note;
trusted key without callback fails closed; reformatted/reordered manifest with
matching counts and an unknown field still verifying (cross-checked against
`nrea verify`), plus mismatched counts/totals rejected; canonical field tampering
failing; wrong trusted key; tampered
signature; malformed/missing-schema signature envelope; path
traversal/absolute/backslash/colon/reserved-name/trailing-dot-space entries
rejected; modified/missing/unexpected files with root `nrea-*` metadata ignored;
invalid manifest fields, duplicate keys, float counts, malformed JSON and
unpaired surrogates rejected; unsigned artifact with/without
`--require-signature`; oversized manifest/signature rejection; linked/reparse
directories, manifest/signature/artifact entries and linked roots (with the
file-symlink test skipping gracefully where Windows denies symlink privilege);
bounded walk depth (32) and file count (20,000); and the 10,000-issue cap.
Java and Python suites cover valid signed artifact
including non-ASCII paths, canonical bytes equal written manifest, trusted key
as hex and JSON file, untrusted-key note, modified/missing/unexpected files,
ignored root `nrea-*` metadata, wrong key, tampered signature, reformatted
manifest still verifying over canonical bytes (cross-checked against `nrea
verify`), mismatched counts/totals rejected, altered manifest failing, unsigned
artifact with/without
`--require-signature`, traversal/absolute/backslash/colon/reserved-name manifest
entries rejected, malformed manifest/signature JSON, unsupported algorithm,
invalid trusted key, detached manifest/signature overrides, CLI exit codes
`0`/`1`/`2` and JSON output; Python also tests the clear missing-`cryptography`
error in API and CLI. Java also tests single-file source launch. Evidence
hygiene assertions run inside the test script (no user/temp paths, no private
key material, no long hex strings).

## Limitations and notes

- **Not a third-party audit.** Results are local measurements on the machine
  above; other OS/JDK/Python/cryptography versions are not independently
  verified here.
- **Canonicalization parity scope.** `nrea verify`, JavaScript, .NET, Java and
  Python all verify canonical manifest bytes. For .NET, Ed25519 authenticity
  still requires an application-supplied callback because .NET 8/10 has no
  built-in Ed25519 API: a trusted key without a callback fails closed with
  `signature_unverifiable`, and a signature without a callback is integrity-only
  (`SignatureVerified = null` with a note). The .NET self-test's Ed25519
  verifier is test-only (BigInteger, not constant-time) and is not part of
  `NreaVerifier.cs`.
- **JavaScript numeric bound.** The JavaScript strict parser rejects manifest
  `file_count`, `total_bytes` and entry `size` values outside IEEE-754 safe
  integers (`Number.isSafeInteger`) and rejects duplicate keys/unpaired
  surrogates; NREA u64 values beyond 2^53 are not representable in JS numbers.
  .NET and Java restrict integer fields to non-negative signed 64-bit values;
  Python accepts non-negative u64 values. All four reject floats, exponents and
  negative values for integer fields.
- **Strict paths.** JavaScript, .NET, Java and Python reject colons anywhere,
  trailing dots/spaces and Windows reserved names in manifest paths for
  cross-platform safety; manifests generated by NREA never contain such paths.
- **Bounds and link checks are check-then-open.** JS, Python and .NET check file
  type/size before opening/reading without an OS-level no-follow open flag (Java
  additionally opens with `NOFOLLOW_LINKS`), so a concurrent path swap between
  check and open remains a residual TOCTOU window. Symlink-creation tests skip
  where the OS denies the privilege (for example Windows without symlink
  privilege); directory-junction/reparse tests exercise the link-skipping and
  rejection paths on those hosts.
- **Unknown JSON fields** in the manifest or signature envelope are ignored by
  all four verifiers (matching serde_json's default for unknown fields);
  duplicate JSON keys and duplicate manifest entries are rejected by the strict
  parsers in JavaScript, .NET, Java and Python, and mismatched `file_count` /
  `total_bytes` are rejected as `manifest_invalid` (matching `nrea verify`). .NET also rejects UTF-8 BOM, invalid UTF-8 and unpaired
  surrogates.
- **No provenance verification** in these app-side verifiers (only manifest
  files + signature); use `nrea verify --provenance` for `nrea-provenance.json`.
- **No protection of the verifier itself.** Client patching, key extraction
  from the client, or a compromised signing key are out of scope; use server
  authority where it matters.

## Portable interoperability check

Development checkout, Linux: install Node, Python with `python3 -m pip install -r integrations/python-verifier/requirements.txt`, and a full JDK 21 for Java. Run:

```bash
python3 scripts/test_sdk_counts.py
NREA_TEST_JAVA=1 python3 scripts/test_sdk_counts.py
cargo test --locked -p nrea-integrity --test wire_roundtrip
cargo build --locked --release -p nrea-cli
bash scripts/sdk-interop.sh
```

The first command needs neither Rust nor Java. It feeds the same independently signed inventory to Node and Python. The second includes Java and fails if `javac` is missing. The Bash suite runs the extended check and each SDK's existing tests against the built CLI (`NREA_BIN` overrides `CARGO_TARGET_DIR/release/nrea`). It checks Java fixture cleanup before removing the temporary classes. No .NET or PowerShell coverage is implied.

The Rust `wire_roundtrip` test and the SDK test vary record order and independently encode the manifest and envelope as compact UTF-8, escaped JSON or indented CRLF. They include unknown extension fields, which are not authenticated and must not drive release decisions. Rust additionally checks byte-for-byte canonicalization and repeat signatures with the same ephemeral key.

The SDK signer uses Python `cryptography`, keeping its ephemeral private key in memory. A binary file and an empty file use names starting with U+E000 and U+1F680 to distinguish UTF-8 byte order from UTF-16 code-unit order. The manifest is reversed and compacted after signing. Both unsigned and pinned signed controls must verify. Incrementing either count alone must cause `manifest_invalid`, no trusted verdict and no files reported verified. This measures format handling, not the trustworthiness of a release publisher. [Paired results](benchmark-results.md#portable-sdk-regression).

## Reproduction

```powershell
# Full end-to-end matrix (uses target/release/nrea.exe; builds only if missing,
# into the existing target/ directory with lock retries; writes evidence)
powershell -ExecutionPolicy Bypass -File scripts/verifier-sdk-tests.ps1

# Individual suites
node --test integrations/javascript/verify-manifest.test.mjs
powershell -ExecutionPolicy Bypass -File integrations/dotnet/NreaVerifierDemo/test-demo.ps1
dotnet run --project integrations/dotnet/NreaVerifierSelfTest -c Release -- target/release/nrea.exe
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
