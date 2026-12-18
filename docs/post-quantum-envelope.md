# Experimental post-quantum hybrid file envelope

Status: **Experimental** (Node >= 24 stdlib only). This is a separate integration that does not
change NREA's Rust `nrea assets` chunked AES-256-GCM format, Ed25519 manifest signatures, or
release verification pipeline.

Tool: `integrations/pq-envelope/nrea-pq-envelope.mjs`
Tests: `integrations/pq-envelope/nrea-pq-envelope.test.mjs` (9 tests)
Related: [post-quantum manifest signing](post-quantum-signing.md) (ML-DSA-65 signatures),
[asset protection](asset-protection.md) (Rust AES-256-GCM streaming format).

## What it does

`nrea-pq-envelope.mjs` encrypts a bounded file (up to 64 MiB) into a self-contained `.nreapq`
envelope and decrypts it back:

1. **ML-KEM-768** (NIST FIPS 203) encapsulates a fresh 32-byte shared key to the recipient's
   ML-KEM-768 public key and produces a 1,088-byte KEM ciphertext.
2. **HKDF-SHA256** derives a 256-bit AES key from the shared key, using the SHA-256 of the
   envelope header as salt and `nrea-pq-envelope-v1` as info.
3. **AES-256-GCM** encrypts the plaintext with a fresh 12-byte nonce and authenticates the
   complete header as AAD; the 16-byte tag is appended to the ciphertext.
4. The binary envelope header binds magic `NREAPQ1\0`, version `1`, algorithm id `1`, the
   16-byte key id (first 32 hex characters of SHA-256 of the public SPKI DER), the KEM
   ciphertext, the nonce, and the ciphertext length.

Why hybrid: ML-KEM provides post-quantum key establishment, while AES-256-GCM provides
authenticated encryption; a 256-bit symmetric key retains roughly 128-bit post-quantum
confidentiality under Grover's algorithm. This is a standard hybrid construction, not a new
cryptographic primitive.

## Commands

```powershell
node integrations/pq-envelope/nrea-pq-envelope.mjs keygen --out-dir ./pq-keys
node integrations/pq-envelope/nrea-pq-envelope.mjs seal ./asset.bin `
  --public-key ./pq-keys/nrea-pq-kem-public.json --out ./asset.nreapq
node integrations/pq-envelope/nrea-pq-envelope.mjs inspect ./asset.nreapq --json
node integrations/pq-envelope/nrea-pq-envelope.mjs open ./asset.nreapq `
  --private-key ./pq-keys/nrea-pq-kem-private.json --out ./asset.dec.bin
node integrations/pq-envelope/nrea-pq-envelope.mjs capabilities --json
```

- `keygen` writes `nrea-pq-kem-public.json` and `nrea-pq-kem-private.json`; it preflights both
  destinations, refuses symlink directories/files, and refuses to overwrite existing files unless
  `--force` is passed. On POSIX, the requested creation modes are `0600` for private keys and
  decrypted outputs and `0644` for public keys and envelopes. The process umask can remove
  permissions: with `umask 077` all four are owner-only. Do not relax the mask to run tests.
  Keep the private key out of releases and source control.
- `seal`/`open` refuse to overwrite existing output without `--force` (atomic no-clobber hard-link
  finalization), write through a temporary file, reject final-component symlinks (including dangling output
  symlinks; `O_NOFOLLOW` where available; ancestor directory links are not checked by this standalone tool), and bound input/key/envelope sizes with chunked
  reads. Unknown options and extra positional arguments are rejected.
- `inspect` prints header metadata only and never decrypts or prints plaintext.
- Exit codes: `0` ok, `1` envelope/authentication/crypto failure, `2` usage or IO error.
- Reports contain key ids and sizes only; they never print key material or plaintext.

## Security properties and fail-closed behavior

- Wrong private key, key-id mismatch, modified header, modified ciphertext, modified tag,
  truncated/extra bytes, bad magic/version/algorithm, malformed/oversized key JSON, BOM/UTF-8
  errors, and unsupported runtime fail closed with a clear error and no output file.
- Fresh KEM encapsulation and nonce on every `seal` call; sealing the same plaintext twice
  produces different envelopes.
- Tests cover roundtrips (empty through 200,000 bytes), fresh-randomness difference, wrong key,
  header/ciphertext/tag tampering, truncation/extension, key-file validation, bounds, CLI exit
  codes, and absence of plaintext/private-key leakage in output.

## Honest limitations

- **Not absolute protection.** Anyone who obtains the private key can decrypt. If the decryption
  key or plaintext is shipped to an untrusted client, the client can be analyzed and the plaintext
  recovered at runtime. Keep authoritative logic and secrets server-side.
- **Experimental integration, not core Rust.** It does not replace `nrea assets encrypt/decrypt`,
  `nrea-manifest.sig.json` (Ed25519), or `nrea verify`; the ML-KEM/ML-DSA support relies on the
  Node 24/OpenSSL build and is not a Rust dependency.
- **Bounded, non-streaming.** The whole input (up to 64 MiB) is read into memory; this is not a
  replacement for the Rust chunked streaming format for large assets.
- **Key distribution is caller responsibility.** Key ids are fingerprints, not trust roots;
  distribute public keys through an authenticated channel.
- **No formal audit.** The construction uses standard primitives, but this repository has not
  commissioned an independent cryptographic audit. Do not claim "unbreakable" or a universal
  99% protection guarantee.
