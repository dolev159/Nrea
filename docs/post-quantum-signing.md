# Experimental post-quantum manifest signing (ML-DSA-65)

Status: **experimental, opt-in, not part of the Rust core.** This document describes
`integrations/pq/nrea-pq.mjs`, a Node.js standard-library-only tool that adds a separate
ML-DSA-65 signature artifact over NREA's canonical manifest bytes.

## Why this exists

NREA already uses two different primitives:

- **AES-256-GCM** for protected assets at rest. AES is a symmetric cipher: Shor's algorithm
  does not break it, and Grover's algorithm only gives a quadratic speedup in key search.
  A 256-bit key therefore retains roughly 128 bits of post-quantum confidentiality.
- **Ed25519** for manifest signatures. Ed25519 is an elliptic-curve signature scheme and is
  **not** post-quantum secure: a sufficiently large quantum computer running Shor's
  algorithm could recover the signing key or forge signatures.

ML-DSA-65 (NIST FIPS 204, formerly Dilithium3) is a post-quantum digital signature scheme.
This tool uses the ML-DSA-65 implementation provided by Node.js / OpenSSL through
`node:crypto` (verified locally on Node v24.14.1, which supports the `ml-dsa-65` key type).

## Scope and honest limits

This tool is experimental and defensive only. It:

- Adds a **separate, optional** signature file, `nrea-manifest.pq.sig.json`, next to the
  existing manifest and Ed25519 signature.
- Signs the **same canonical manifest bytes** that NREA's Ed25519 signature and
  `integrations/javascript/verify-manifest.mjs` use.
- Does **not** modify the Rust core, `nrea verify`, or Ed25519 verification. Existing
  Ed25519 tooling continues to work unchanged and ignores root `nrea-*` metadata files.
- Does **not** provide absolute protection. It is one additional, optional signature
  check, not a guarantee of post-quantum security for the whole system.

Important limitations:

- **Key management and trust are the caller's responsibility.** A valid signature only
  proves possession of the private key corresponding to the public key the caller chose
  to trust. Distributing that public key safely, pinning it, rotating it, and revoking it
  are out of scope.
- **Client-side keys and logic remain extractable.** If a signing key is shipped inside a
  client application or protected by client-side code, an attacker with access to that
  client can extract it. Server-side or offline signing keys remain the stronger model.
- **Private key files are plaintext JSON** (PKCS#8 DER, base64 encoded), created with
  restrictive file permissions where the OS supports them. They are not passphrase
  encrypted. Store them offline or in a secret manager, never in a repository.
- **The manifest and assets are not encrypted by this tool.** AES-256-GCM at rest is
  separate. The PQ signature does not hide file names, sizes, or hashes.
- **No freshness, transparency, or rollback protection.** An attacker who can replace the
  whole artifact (manifest, signature, and files) with an older validly signed version is
  not prevented by this tool. There is no timestamp authority or append-only log.
- **The PQ signature covers the manifest, not the files directly.** File presence, size,
  and SHA-256 integrity are checked by `nrea verify` or
  `integrations/javascript/verify-manifest.mjs`. A changed file on disk does not change
  the manifest bytes, so the PQ check alone still passes; run both checks.
- **Single algorithm, single key.** Only `ml-dsa-65` and `schema_version` `"1.0"` are
  accepted. There is no multi-signature, threshold, or hybrid Ed25519+ML-DSA mode.
- **Implementation dependency.** Correctness and side-channel resistance depend on the
  Node.js/OpenSSL build in use. The tool fails closed (exit code 2) when `node:crypto`
  does not support `ml-dsa-65`. ML-DSA signing in OpenSSL may be hedged (randomized), so
  two signatures over the same manifest can differ while both remain valid.
- **Experimental format.** The JSON schema may change before any stabilization. Do not
  present it as a production or compliance guarantee.

## Requirements

- Node.js with `node:crypto` support for `ml-dsa-65` (tested with Node v24.14.1).
- No npm dependencies; only Node standard library modules and the existing
  `integrations/javascript/verify-manifest.mjs` canonicalization helper.

Check support:

```sh
node integrations/pq/nrea-pq.mjs capabilities
node integrations/pq/nrea-pq.mjs capabilities --json
```

`capabilities` (alias `info`) prints whether `ml-dsa-65` is supported and exits 0 when it
is, or exits 2 when it is not.

## Usage

All commands are run from the repository root or any directory; paths in reports are
sanitized to relative paths or base names and never echo absolute paths or private key
material.

### 1. Generate a keypair

```sh
node integrations/pq/nrea-pq.mjs keygen --out-dir ./pq-keys
```

This creates two files in the output directory:

- `ml-dsa-65-public.json` — public key (safe to distribute to verifiers)
- `ml-dsa-65-private.json` — private key (keep secret; never commit)

`keygen` uses create-new semantics and fails with exit code 2 if either file already
exists, or if the output directory is a symlink. If the second file cannot be written, a
newly created first file is removed. It never logs private key material.

### 2. Sign an artifact

```sh
node integrations/pq/nrea-pq.mjs sign ./protected-artifact --key ./pq-keys/ml-dsa-65-private.json
```

By default this writes `./protected-artifact/nrea-manifest.pq.sig.json`. Options:

- `--out <file>` — write the signature envelope elsewhere.
- `--force` — replace an existing regular output file. Without it, an existing output is
  refused (exit 2). Final-component symlink outputs are always refused; ancestor directory links are not checked by this standalone tool.
- `--json` — print a machine-readable report.

The manifest (`nrea-manifest.json`) is read with a 16 MiB bound, strictly parsed
(duplicate keys, UTF-8 BOM, trailing data, and unsafe paths are rejected), validated
against the manifest schema, canonicalized with `canonicalManifestBytes`, and signed with
`crypto.sign(null, canonicalBytes, privateKey)`. The output is written atomically through
a temporary file in the same directory and renamed into place; temporary files are
removed on failure.

### 3. Verify an artifact

```sh
node integrations/pq/nrea-pq.mjs verify ./protected-artifact --public-key ./pq-keys/ml-dsa-65-public.json --require-pq
```

Options:

- `--public-key <file>` — required trusted ML-DSA-65 public key JSON file.
- `--require-pq` — fail (exit 1) if `nrea-manifest.pq.sig.json` is missing. Without this
  flag, a missing PQ signature is reported as unsigned and verification of the manifest
  structure still succeeds.
- `--json` — print a machine-readable report.

Verification checks, failing closed on any mismatch:

- Artifact directory exists and is a directory.
- `nrea-manifest.json` is a regular, non-symlink file within 16 MiB; it parses strictly
  and passes manifest validation (schema, algorithm, file count, total bytes, safe paths,
  SHA-256 format, no duplicate entries).
- The trusted public key file is bounded, valid JSON, `algorithm` `"ml-dsa-65"`,
  `schema_version` `"1.0"`, a valid SPKI DER key of type `ml-dsa-65`, and its `key_id`
  equals the first 16 hex characters of SHA-256(SPKI DER).
- `nrea-manifest.pq.sig.json` is a regular, non-symlink file within 64 KiB; it parses
  strictly (duplicate keys, BOM, trailing data rejected) and has a valid envelope:
  `schema_version` `"1.0"`, `algorithm` `"ml-dsa-65"`, valid `key_id`,
  `public_key_spki_hex` bounded and equal to the trusted key, `manifest_sha256` equal to
  SHA-256 of the canonical manifest bytes, canonical base64 `signature_base64` decoding
  to exactly 3309 bytes, and optional `created_utc` well-formed.
- `crypto.verify(null, canonicalBytes, trustedPublicKey, signature)` returns true.

The report explicitly notes `file_integrity: "not_checked"` (JSON) / a note in text mode.
To verify files as well, run the existing verifier:

```sh
node integrations/javascript/verify-manifest.mjs ./protected-artifact
```

or the Rust CLI:

```sh
nrea verify ./protected-artifact
```

The PQ metadata file matches the root `nrea-*` metadata convention, so
`verify-manifest.mjs` ignores it as an artifact file (it does not count as unexpected).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success: keys generated, signed, or verification passed |
| 1 | Verification or signing failure (bad/tampered manifest or signature, missing required signature, invalid manifest) |
| 2 | Usage or I/O error (bad arguments, missing artifact directory, unreadable key file, existing output without `--force`, symlink refusal, `ml-dsa-65` unsupported) |

## File formats

### Public key: `ml-dsa-65-public.json`

```json
{
  "schema_version": "1.0",
  "algorithm": "ml-dsa-65",
  "key_id": "<16 lowercase hex chars = first 16 hex of SHA-256(SPKI DER)>",
  "public_key_spki_hex": "<hex-encoded DER SubjectPublicKeyInfo>"
}
```

`key_id` is deterministic for a given SPKI DER. It is an identifier, not a trust anchor:
a verifier must still be supplied the expected public key out of band.

### Private key: `ml-dsa-65-private.json`

```json
{
  "schema_version": "1.0",
  "algorithm": "ml-dsa-65",
  "key_id": "<16 lowercase hex chars>",
  "private_key_pkcs8_base64": "<base64-encoded DER PKCS#8 private key>"
}
```

Keep this file private. The tool never prints or logs its contents.

### Signature envelope: `nrea-manifest.pq.sig.json`

```json
{
  "schema_version": "1.0",
  "algorithm": "ml-dsa-65",
  "key_id": "<16 lowercase hex chars>",
  "public_key_spki_hex": "<hex-encoded DER SPKI matching key_id>",
  "manifest_sha256": "<SHA-256 hex of canonical manifest bytes>",
  "signature_base64": "<base64 ML-DSA-65 signature, 3309 bytes>",
  "created_utc": "<optional ISO-8601 UTC timestamp>"
}
```

The signature is computed over the canonical manifest bytes produced by
`canonicalManifestBytes(manifest)` in `integrations/javascript/verify-manifest.mjs`
(the same bytes used by NREA's Ed25519 signature). `created_utc` is informational and is
not covered by the signature.

## Canonical manifest compatibility

`integrations/pq/nrea-pq.mjs` imports `canonicalManifestBytes` from
`integrations/javascript/verify-manifest.mjs` rather than reimplementing canonicalization.
It re-validates the manifest strictly before canonicalizing because the shared helper
assumes already-validated input. The resulting canonical bytes match
`nrea-integrity`'s `canonical_manifest_bytes` and the Rust `nrea verify` path.

## Privacy and hardening behavior

- Bounded reads: manifest 16 MiB, key files 64 KiB, signature file 64 KiB, signature
  base64 8192 characters, SPKI hex 8192 characters, PKCS#8 base64 16384 characters.
- Strict JSON parser rejects duplicate object keys, UTF-8 BOM, trailing data, unpaired
  surrogates, invalid UTF-8, and nesting deeper than 64.
- Symlinks are refused for manifests, key files, and signature files, and for outputs.
- Outputs are written through a same-directory temporary file and atomic rename; keygen
  writes with create-new semantics and cleans up a partial pair.
- Reports contain only sanitized paths, key IDs, hashes, and status; they never include
  absolute paths or private key bytes.
- No network access and no npm dependencies.

## Tests

Run:

```sh
node --test integrations/pq/nrea-pq.test.mjs
```

The suite covers: keygen and existing-file refusal; key_id determinism; canonical bytes
agreement with `verify-manifest.mjs`; sign/verify; tampered manifest; tampered signature;
wrong public key; missing signature with and without `--require-pq`; malformed JSON,
duplicate keys, BOM, unsupported algorithm/schema, oversized signature file, oversized
base64, and wrong signature length; key_id and embedded-key mismatches; overwrite
protection and `--force`; symlink refusal (uses a directory junction on Windows when file
symlinks are not permitted); temp-file cleanup; invalid manifest rejection; CLI exit
codes; no leakage of private material or absolute paths in output; and, when
`target/release/nrea` (or `$NREA_BIN`) is built, signing and verifying a real
`nrea protect` artifact while confirming the classic verifier still accepts it.

## Related files

- `integrations/pq/nrea-pq.mjs` — CLI and exported functions/constants.
- `integrations/pq/nrea-pq.test.mjs` — Node test suite.
- `integrations/javascript/verify-manifest.mjs` — canonicalization, Ed25519 and file
  integrity verifier (unchanged by this feature).
