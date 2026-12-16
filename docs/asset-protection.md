# Asset Protection and Signed Distribution Metadata

NREA's asset-protection workflow connects **asset classification** to
**delivery guidance**. It does not try to make a client-side asset impossible to
extract. Instead it records, in a deterministic and optionally signed manifest,
what each asset is, which distribution channel it belongs in, and whether the
artifact still matches that record.

The workflow is:

1. Classify assets with policy globs (`nrea scan`).
2. Keep non-public assets out of the public release (`nrea protect` archives
   sensitive assets to a private directory outside the public output).
3. Publish a signed asset distribution manifest (`nrea assets manifest
   --sign-key`).
4. Verify asset hashes, coverage, and signature against a trusted key
   (`nrea assets verify --public-key`).
5. For `private` assets stored in backups, object stores, or private artifact
   storage, optionally encrypt them at rest with AES-256-GCM (`nrea assets
   keygen`, `nrea assets encrypt`, `nrea assets decrypt`). File encryption uses
   a bounded-memory chunked streaming format by default; encryption at rest
   protects storage, not a client that legitimately decrypts the asset.

## Classification and distribution model

Asset classification uses the `assets` section of the NREA policy:

- `assets.sensitive_globs` matches first -> sensitivity `sensitive`
- `assets.internal_globs` matches next -> sensitivity `internal`
- `assets.public_globs` matches next -> sensitivity `public`
- no match -> sensitivity `unknown`

The default policy already classifies `**/*private*`, `**/*secret*`,
`**/*proprietary*`, and `**/*.secret.dat` as sensitive; `**/*.dat`, `**/*.pak`,
`**/*.bundle`, `**/*.asset`, `**/*.bin`, and `**/*.rules` as internal; and
common documentation/image files as public. Policies are configurable, so the
distribution channel follows whatever the policy classifies.

Every asset entry derives a distribution channel from its sensitivity:

| Sensitivity | Distribution | Meaning |
| --- | --- | --- |
| `public` | `public` | Safe to serve from a public CDN or public artifact store. |
| `internal` | `authenticated` | Not for anonymous distribution; deliver through authenticated endpoints or restricted release channels. |
| `sensitive` | `private` | Keep out of public release trees; deliver only from private storage after authorization. |
| `proprietary` | `private` | Treated like sensitive/proprietary material; private delivery only. |
| `unknown` | `authenticated` | Fail-safe default: do not expose anonymously until classified. |

The mapping is intentionally fail-safe: an unclassified file is not assumed to
be public. `proprietary` is a valid manifest sensitivity value (and maps to
`private`), although the built-in scanner currently emits `sensitive` for
sensitive-glob matches.

## What is produced

`nrea assets manifest <dir>` writes `nrea-assets.json` at the artifact root
(or to `--output`). Root metadata files starting with `nrea-` (including the
asset manifest and signature themselves) are excluded from the asset list.

Manifest (`schema_version` `1.0`):

```json
{
  "schema_version": "1.0",
  "artifact_label": "<release directory basename only>",
  "generated_utc": "YYYY-MM-DDTHH:MM:SSZ",
  "algorithm": "sha256",
  "asset_count": 4,
  "total_bytes": 1234,
  "assets": [
    {
      "path": "assets/level1.dat",
      "size": 123,
      "sha256": "<64 lowercase hex chars>",
      "sensitivity": "internal",
      "distribution": "authenticated",
      "reason": "matches policy assets.internal_globs"
    }
  ]
}
```

The manifest is deterministic:

- Assets are sorted by relative path and paths use forward slashes.
- `asset_count` and `total_bytes` are recomputed from the entries.
- `artifact_label` is the release directory basename, never an absolute path.
- `generated_utc` is derived from the newest included asset modification time,
  so identical trees produce identical canonical bytes and signatures across
  runs instead of changing with the wall clock.
- Canonical bytes are pretty-printed JSON with sorted assets and a trailing
  newline. The same bytes are written to disk and hashed/signed.

Signature envelope (`nrea-assets.sig.json`, `schema_version` `1.0`):

```json
{
  "schema_version": "1.0",
  "algorithm": "ed25519",
  "public_key": "<64 hex chars>",
  "manifest_sha256": "<sha256 of canonical nrea-assets.json bytes>",
  "signature": "<128 hex chars>"
}
```

The signature is Ed25519 over the canonical manifest bytes. Verification
reuses the same key format and signature checks as `nrea verify`. The JSON
schemas are in [`schemas/assets.schema.json`](../schemas/assets.schema.json)
(top-level manifest plus `$defs.signatureEnvelope`).

## Commands

```sh
# 1. Inventory and classify assets
nrea scan ./release --json scan.json

# 2. Stage a protected copy; sensitive assets are archived outside the public output
nrea protect ./release --output ./prepared --sign-key signing-key.json

# 3. Build and sign asset distribution metadata
nrea keygen --out signing-key.json --public-out public-key.json   # once; keep private key secret
nrea assets manifest ./prepared --sign-key signing-key.json

# 4. Verify hashes, coverage, and signature with a trusted public key
nrea assets verify ./prepared --public-key public-key.json --require-signature --json assets-verify.json
```

### `nrea assets manifest`

```text
nrea assets manifest <dir> [--profile standard|--policy <file>]
    [--output <file>] [--sign-key <file>] [--json <report>]
```

- `--output <file>`: manifest path. Defaults to `<dir>/nrea-assets.json`.
- `--sign-key <file>`: Ed25519 private key JSON (same format as `nrea keygen`).
  Writes `nrea-assets.sig.json` next to the manifest.
- `--profile` / `--policy`: select the classification policy (default
  `standard`).
- `--json <report>`: write a JSON summary with asset/distribution counts,
  manifest SHA-256, and signing status.

### `nrea assets verify`

```text
nrea assets verify <dir> [--public-key <hex-or-file>] [--require-signature] [--json <file>]
```

Checks:

- manifest schema version, algorithm, basename-only `artifact_label`, counts,
  valid relative paths, valid sensitivity/distribution values and mapping,
  and lowercase SHA-256 fields;
- every listed asset exists and matches its recorded size and SHA-256
  (missing or modified assets are reported);
- unexpected files in the tree that are not in the manifest (NREA root
  metadata files are ignored);
- signature envelope format, `manifest_sha256`, and Ed25519 signature.

Trust semantics match `nrea verify`: with a trusted `--public-key`, the
embedded key must match it; without a trusted key a valid signature yields
`signature_ok: true`, `signature_trusted: null`, and a note explaining that
trust was not established. A malformed `--public-key` fails closed with an
issue and exit code 1. Exit codes: `0` valid, `1` verification failed,
`2` usage or IO error.

## Authenticated delivery guidance

Signing metadata is not the same as protecting an asset. Use the distribution
field to drive delivery:

- **Never ship `private` assets in a public release tree.** Archive them in
  private storage (object store with no public read policy, private artifact
  registry, or a server you control) and keep them out of public installers,
  public repositories, and public CDNs.
- **Deliver `private` and `authenticated` assets through a server you
  control.** Require authentication and authorization on the server, then issue
  short-lived signed URLs or tokens scoped to the authenticated user and
  specific asset. Do not rely on an unguessable URL alone.
- **Keep authoritative decisions server-side.** Entitlement checks, license
  validation, decryption keys, and access decisions must not be trusted to the
  client. A client can be patched, inspected, or run in a debugger.
- **Use TLS and access-controlled storage.** Private buckets should block
  anonymous access; signed URL expiry should be short; logs should record
  issuance without logging secrets.
- **Verify manifests in CI, installers, and launchers.** Pin the trusted public
  key outside the artifact and fail closed on missing/invalid signatures when
  `--require-signature` is used. This detects tampering after signing, but only
  where verification is actually enforced.

### Encryption at rest vs. client extraction

Encrypting assets at rest protects backups, disks, and storage buckets against
unauthorized storage access. It does **not** make an asset impossible to
extract once a legitimate client can decrypt and use it: keys delivered to a
client, decrypted memory, rendered output, and patched clients are all
observable by a determined analyst. Client-side encryption is at most an
obfuscation/effort layer, not a secrecy boundary. Treat any asset delivered to
a client as copyable; use server-side authorization and keep the most valuable
authoritative data and logic on the server. NREA does not implement DRM,
license enforcement, or a client-side decryption runtime.

### Signed metadata vs. secrecy

The asset manifest itself is metadata. It contains relative paths, sizes,
SHA-256 digests, sensitivity labels, and distribution guidance; it does not
contain asset contents or encryption keys. Publishing a signed manifest proves
integrity and who signed it, but it can also reveal file names and structure.
If asset names or sizes are themselves sensitive, keep the manifest private or
publish only the minimum metadata needed by the verifier. Never put secrets,
tokens, private keys, or personal paths in the manifest.

## Encryption at rest for private assets

`nrea assets` can encrypt individual private assets at rest with authenticated
encryption, and decrypt them back byte-identically when an operator or a
trusted server-side process holds the key. This is a storage-confidentiality
tool for backups, private object stores, and private artifact repositories. It
is not DRM and it does not hide an asset from a client that is allowed to
decrypt and use it.

### Cryptographic primitive

- **Algorithm:** AES-256-GCM (authenticated encryption with associated data).
- **Implementation:** RustCrypto `aes-gcm` crate `0.11.1` (crate license
  `Apache-2.0 OR MIT`), added directly to `crates/nrea-assets/Cargo.toml`. No
  custom cryptography is implemented by NREA; the streaming format is a
  standard composition of independent AES-256-GCM messages plus SHA-256
  header binding, not a new cipher or mode.
- **Key:** 32 random bytes (256 bits) generated from the operating system
  CSPRNG through the crate's `getrandom` path. The same key file format is
  used for streaming and legacy envelopes.
- **Nonce:** a fresh random 96-bit (12-byte) nonce is generated for every
  encrypted chunk in the streaming format (and once per message in a legacy
  envelope) and stored in the chunk record/envelope. Never reuse a key/nonce
  pair; GCM nonce reuse is catastrophic, so do not hand-edit chunk records,
  reuse a key for an externally chosen nonce, or implement a custom
  encryptor. With random 96-bit nonces, NIST SP 800-38D bounds a key to at
  most 2^32 messages (chunks); a 1 MiB chunk makes that about 4 PiB of
  plaintext per key, so rotate keys well before that and do not use one key
  across trust boundaries.
- **Tag:** 128-bit GCM authentication tag, appended to each ciphertext chunk
  (and to the ciphertext inside a legacy envelope). Decryption verifies the
  tag of each chunk before writing that chunk's plaintext; a wrong key, wrong
  AAD, or modified nonce/ciphertext/tag fails closed, and any partial output
  file is removed.
- **Associated data (AAD):** optional UTF-8 string supplied with `--aad` on
  both encrypt and decrypt (for example an asset path and version). AAD is
  authenticated but not encrypted; it must match exactly at decryption. In
  the streaming format the user AAD is bound into every chunk's GCM
  associated data together with the authenticated stream header, chunk index,
  and final-chunk flag (see below).

### Commands

```sh
# 1. Generate a throwaway or per-environment asset encryption key (once).
#    Use a .key suffix: .gitignore already ignores *.key.
nrea assets keygen --out /secure/path/asset-encryption.key

# 2. Encrypt a private asset at rest (streaming format; never overwrites an
#    existing output).
nrea assets encrypt ./private-storage/assets/private-design.dat \
  --output ./private-storage/assets/private-design.dat.enc \
  --key-file /secure/path/asset-encryption.key \
  --aad "assets/private-design.dat:v1" \
  --json ./private-storage/assets/private-design.dat.enc.json

# 3. Decrypt to a new path (auto-detects streaming or legacy envelope; never
#    overwrites an existing output).
nrea assets decrypt ./private-storage/assets/private-design.dat.enc \
  --output /secure/tmp/private-design.dat \
  --key-file /secure/path/asset-encryption.key \
  --aad "assets/private-design.dat:v1" \
  --json /secure/tmp/private-design.dec.json
```

`--aad` is optional; if omitted, the associated data is empty. Encrypt and
decrypt must use the same AAD.

- **Exit codes:** `0` success; `1` authentication or format failure (wrong
  key, wrong AAD, tampered header/chunk/nonce/tag, truncated stream, trailing
  data, reordered/duplicated chunk, malformed or unsupported envelope/stream);
  `2` usage or IO error (missing input/key, malformed key file, existing
  output path, same input and output, legacy envelope size limit, write
  failure).
- **No overwrite:** `keygen`, `encrypt`, and `decrypt` refuse to overwrite an
  existing output path. Key files use `create_new` (O_EXCL semantics) with
  `0600` permissions on Unix, so an existing key path is never replaced even
  under a local race; encrypted/decrypted output is created exclusively with
  `create_new` and `0600` on Unix. Failed decrypts remove any partial output
  file; failed encrypts remove any partial output file.
- **Default streaming mode (bounded memory):** `nrea assets encrypt` writes
  the chunked streaming format described below for every new encryption. It
  reads and writes fixed 1 MiB plaintext chunks, so memory use is
  O(chunk size) rather than O(file size) and there is no whole-file 256 MiB
  cap on the streaming path; file sizes are handled with checked 64-bit
  arithmetic (chunk count up to the u64 limit, practically bounded by the
  filesystem). A 0-byte file is encoded as one final empty chunk so its header
  is authenticated too.
- **Legacy whole-file envelope compatibility:** `nrea assets decrypt` (and
  `decrypt_file`) auto-detects the streaming magic line and otherwise parses
  the legacy JSON envelope unchanged. The legacy format remains available
  through the in-memory `encrypt_bytes`/`decrypt_bytes` library API for small
  payloads and is still subject to the legacy 256 MiB
  (`MAX_ASSET_ENCRYPT_BYTES`) cap with whole-file memory use; the CLI no
  longer writes it for file encryption.
- **JSON reports:** `--json <file>` on `encrypt`/`decrypt` writes the outcome
  metadata (algorithm, format, plaintext bytes/hash, envelope bytes, chunks,
  AAD hash; legacy encryption also has a `nonce`, streaming reports
  `"nonce": null`) and never contains key material.
- **Input checks:** inputs must be regular files; symlinks/reparse points and
  directories are rejected. Keys are never printed to stdout or stderr.

### Chunked streaming format (default for file encryption)

New `encrypt_file` / CLI encryptions write a binary stream with a small
ASCII/JSON header followed by independent AES-256-GCM chunk records. Exact
layout (`schema_version` `1.0`, `chunk_size` fixed at `1048576` = 1 MiB):

```text
magic line:   "nrea-asset-encrypted-stream\n"                      (ASCII, 28 bytes)
header line:  compact single-line JSON + "\n"                      (<= 64 KiB bound)
chunk record: nonce (12 bytes) || ciphertext (plaintext_len bytes) || tag (16 bytes)
```

The header line is compact JSON in this field order:

```json
{"magic":"nrea-asset-encrypted-stream","schema_version":"1.0","algorithm":"aes-256-gcm","stream_id":"<32 lowercase hex chars>","chunk_size":1048576,"chunk_count":1,"plaintext_bytes":245,"aad_sha256":"<64 lowercase hex chars>"}
```

- **Stream identifier:** each encryption generates a fresh random 128-bit
  `stream_id` (32 lowercase hex characters) and stores it in the header. The
  header hash in every chunk's AAD covers `stream_id`, so chunk records from
  two independently encrypted streams cannot be spliced together even when
  plaintext length and user AAD are identical. `stream_id` is random metadata,
  not secret key material.
- **Chunking:** plaintext is split into fixed 1 MiB chunks. `chunk_count` is
  `ceil(plaintext_bytes / 1 MiB)`, except an empty plaintext (0 bytes) is
  encoded as `chunk_count = 1` with one final empty chunk (12-byte nonce +
  16-byte tag only) so the header is authenticated by a tag. Every non-final
  chunk has exactly 1 MiB of plaintext; the final chunk has the remaining
  `1..=1 MiB` bytes (or 0 bytes only for the empty file). Chunk record lengths
  are derived from the authenticated header; there is no per-record length
  field.
- **Nonce:** each chunk uses a fresh random 96-bit (12-byte) nonce from the
  OS CSPRNG, stored in that chunk record. GCM nonce reuse under one key is
  catastrophic; using independent random nonces follows the same NIST SP
  800-38D random-nonce bound as legacy envelopes (at most 2^32 messages/chunks
  per key; rotate keys well before that). The nonce is authenticated
  indirectly because changing it makes GCM tag verification fail.
- **AEAD associated data binding:** for chunk `i` (0-based) with final flag
  `F` (`1` for the final chunk, `0` otherwise), the GCM associated data is:

  ```text
  "nrea-asset-encrypted-stream/v1/chunk" ||
  SHA-256(exact header line bytes including "\n") ||
  uint64_be(len(user_aad)) || user_aad ||
  uint64_be(i) || F
  ```

  This fixed, unambiguous layout binds the exact header (magic, schema,
  algorithm, stream ID, chunk size, chunk count, total plaintext length, AAD
  digest) and the user AAD into every chunk tag, plus the chunk index and
  final-chunk flag. Reordering, duplicating, dropping, or splicing chunks
  from another stream/file fails GCM authentication; truncation is also
  caught by the header's total length and expected file size. The header also stores
  `aad_sha256` for a clear early diagnostic on AAD mismatch; even if an
  attacker rewrites that field to match a different AAD, the header hash in
  the chunk AAD changes and GCM authentication fails.
- **Header validation:** decrypt rejects unsupported magic, schema version,
  algorithm, or chunk size, a malformed `stream_id`, inconsistent
  `chunk_count`/`plaintext_bytes`, a header line longer than 64 KiB, or a
  header that is not a complete JSON line. The expected total file size is
  `28 + header_line_len + plaintext_bytes + chunk_count * 28`; shorter input
  is reported as truncation and longer input as unexpected trailing data.
  After the final chunk, one extra read verifies there are no trailing bytes.
- **Fail-closed output handling:** each chunk is authenticated before its
  plaintext is written. On any authentication, format, or IO failure the
  partially written output file is removed and no output is left behind.
  Existing output paths are never overwritten (`create_new`), and input and
  output must be different paths.
- **Bounded memory and limits:** encryption and decryption stream through
  `std::io::Read`/`Write` with a 1 MiB plaintext buffer (plus one ~1 MiB
  ciphertext/plaintext buffer), so peak working memory is O(chunk size), not
  O(file size). There is no arbitrary 256 MiB plaintext cap on this path;
  sizes and file-length arithmetic are checked 64-bit arithmetic. The header
  line is bounded to 64 KiB. The format is not compressed.
- **Metadata visibility:** the magic line and header are not encrypted. They
  reveal format/version/algorithm, random stream ID, chunk size, exact
  plaintext byte length, chunk count, AAD digest, and each chunk's nonce and
  ciphertext length (approximately plaintext length). Treat that metadata as
  private if asset sizes or structure are sensitive.
- **Randomized encryption:** every chunk has a fresh random nonce, so
  encrypting the same plaintext twice produces different chunk records.
- **Backward compatibility:** the magic line distinguishes this format from
  the legacy whole-file JSON envelope, which begins with `{`. `decrypt_file`
  and the CLI decrypt both formats automatically; legacy envelopes decrypt
  unchanged (see below). `decrypt_file_stream` is available when a caller
  wants to require the streaming format explicitly.

### Legacy whole-file envelope format (decrypt compatibility)

The original `schema_version` `1.0` JSON envelope is still decrypted
unchanged by `decrypt_file`, `decrypt_bytes`, and the CLI. It is now produced
only by the in-memory `encrypt_bytes` library API (and historical files):

```json
{
  "magic": "nrea-asset-encrypted",
  "schema_version": "1.0",
  "algorithm": "aes-256-gcm",
  "nonce": "<24 lowercase hex chars = 12-byte GCM nonce>",
  "aad_sha256": "<64 lowercase hex chars = SHA-256 of the AAD bytes>",
  "ciphertext": "<hex of ciphertext || 16-byte GCM tag>"
}
```

- `magic` must be `nrea-asset-encrypted`, `algorithm` must be `aes-256-gcm`,
  and `schema_version` must be `1.0`; anything else is rejected as an invalid
  encrypted asset.
- `aad_sha256` records the SHA-256 of the AAD for diagnostics; a mismatch is
  reported as an authentication failure before GCM verification. Security
  comes from the GCM tag over the ciphertext and AAD, not from this field.
- The envelope contains no key material. It does reveal ciphertext length
  (approximately the plaintext length) and the nonce; treat it as private
  metadata if asset sizes are sensitive.
- The envelope is deterministic-input-in / random-nonce-out: encrypting the
  same plaintext twice produces different nonces and ciphertexts.
- Legacy decrypt is still whole-file and bounded at 256 MiB plaintext
  (`MAX_ASSET_ENCRYPT_BYTES`) because the JSON envelope is read and parsed in
  memory; new file encryptions use the streaming format above instead.

### Key file format and handling

`nrea assets keygen --out <file>` writes a JSON key file (never printed,
never overwritten):

```json
{
  "schema_version": "1.0",
  "algorithm": "aes-256-gcm",
  "key": "<64 lowercase hex chars = 32 random bytes>",
  "warning": "Symmetric asset encryption key (AES-256-GCM). Keep it secret, keep it server-side or offline, and never commit or ship it."
}
```

Key custody guidance:

- **Keep the key server-side or offline**, in a secret manager or encrypted
  key store that is separate from the encrypted assets. The key is symmetric:
  anyone who has it can decrypt every asset encrypted under it.
- **Never commit, log, or ship the key.** Name key files with a `.key` suffix
  (for example `asset-encryption.key`), which is already covered by the
  repository's `.gitignore` pattern `*.key`. Also keep them outside release
  artifacts and public repositories; run `git check-ignore -v <path>` before
  relying on ignore rules. The JSON key format is not encrypted at rest by
  NREA itself; rely on file permissions (`0600` on Unix) plus full-disk or
  secret-manager encryption.
- **Do not reuse one key across trust boundaries.** Use separate keys per
  environment or customer where possible, and never reuse a key as a signing
  key or vice versa.
- **Rotate on exposure or suspected exposure.** Generate a new key, decrypt
  and re-encrypt affected assets under the new key, then retire the old key.
  NREA does not automate rotation, key derivation, password-based encryption,
  or revocation; those are operator processes. There is no key ID embedded in
  the stream header or legacy envelope, so track which key encrypted which
  asset yourself.
- **Keep the manifest separate.** Encrypting an asset changes its bytes, so
  rebuild `nrea assets manifest` after encrypting if the encrypted file is
  part of the artifact tree, and never put key material or key file paths in
  the manifest.

### Honest limitations of encryption at rest

- **Decryption on an untrusted client exposes plaintext.** If a client can
  decrypt the asset to use it, the key, the plaintext in memory, and the
  rendered output are observable by a determined analyst. Encryption at rest
  is not DRM, not license enforcement, and not a client-secrecy boundary.
- **Combine with authenticated delivery and private storage.** Use server-side
  authorization, short-lived signed URLs, TLS, access-controlled buckets, and
  signed asset manifests. Keep the most valuable authoritative data and logic
  on the server.
- **No protection from an attacker who has the key.** Anyone holding the key
  file can decrypt the assets. Key custody is the security boundary.
- **No key rotation, key IDs, revocation, or password-based keys.** The tool
  uses raw 32-byte keys only; deriving keys from passwords or managing key
  history is out of scope. Neither format embeds a key ID.
- **Legacy envelope remains whole-file.** The old JSON envelope is still
  whole-file, capped at 256 MiB, and memory-proportional to plaintext plus the
  hex JSON envelope. New file encryption uses the chunked streaming format,
  whose memory use is O(1 MiB chunk) with no arbitrary whole-file cap.
- **Metadata is not encrypted.** The streaming magic/header reveals format,
  schema version, algorithm, random stream ID, chunk size, exact plaintext
  length, chunk count, AAD digest, and per-chunk nonce/ciphertext lengths; a
  legacy envelope reveals nonce, AAD digest, ciphertext length, algorithm, and
  schema version.
- **Streaming format composition limits.** Each chunk is an independent
  AES-256-GCM message bound to the header, user AAD, index, and final flag;
  the header is authenticated through its SHA-256 digest in every chunk's
  AAD. This is standard AEAD composition (not a new primitive), but it does
  not hide metadata, compress data, or provide random-access decryption in
  the CLI (decryption is sequential). Nonce uniqueness relies on the OS
  CSPRNG and the random-nonce message bound (2^32 chunks per key); rotate
  keys well before that. Partial output is deleted on failure on a best-effort
  basis (if the filesystem itself refuses deletion, a local observer could
  see partial authenticated chunks).
- **NREA does not implement DRM.** Do not describe encrypted assets as
  unextractable or use this feature as a substitute for server-side access
  control.

## Limitations

- **Tamper evidence, not absolute protection.** Local verification proves the
  manifest and assets match what was signed (and, with a trusted key, who
  signed it). Anyone can generate a fresh keypair and sign a forged tree;
  authenticity requires pinning a trusted public key.
- **The server is authoritative.** Client-side checks can be bypassed by
  patching or replacing the client. Enforce access control and entitlement
  decisions on the server.
- **Extraction cannot be prevented on an untrusted client.** Once an asset is
  delivered and usable by a client, a determined analyst can observe it.
  NREA reduces accidental exposure and provides tamper evidence; it does not
  promise secrecy of delivered assets.
- **Classification is policy/pattern-based.** Glob rules can miss files or
  produce false positives; review the policy for your project. Unclassified
  files default to `authenticated`, not `public`.
- **Bounded verification.** Walks are bounded by policy/walk limits; truncated
  scans refuse to build a manifest and truncated verification is incomplete
  and fails. Symlinks/reparse points are not followed.
- **No revocation or transparency log.** Key rotation, revocation, and public
  transparency are the operator's responsibility (use a trusted distribution
  channel and key custody process). NREA's signing is local and offline.
- **`generated_utc` is reproducible metadata.** It reflects the newest included
  asset modification time rather than the wall-clock time of the command, so
  it is not a trusted build timestamp.

## Demo fixture and measured output

The synthetic fixture in `fixtures/asset-demo/` contains public, internal,
sensitive, and unclassified files. Raw evidence from the demo run is stored in
`benchmarks/raw/asset-demo/` (unsigned manifest and verification, plus a signed
manifest/signature verified with a throwaway public key; the throwaway private
key is never committed).

```sh
# Build and verify the unsigned fixture manifest
nrea assets manifest fixtures/asset-demo \
  --output benchmarks/raw/asset-demo/manifest.json \
  --json benchmarks/raw/asset-demo/manifest-report.json
cp benchmarks/raw/asset-demo/manifest.json fixtures/asset-demo/nrea-assets.json
nrea assets verify fixtures/asset-demo --json benchmarks/raw/asset-demo/verify.json
rm fixtures/asset-demo/nrea-assets.json

# Signed demo with a throwaway key (private key kept outside the repository)
nrea keygen --out <temp>/key.json --public-out benchmarks/raw/asset-demo/public-key.json
nrea assets manifest fixtures/asset-demo \
  --output benchmarks/raw/asset-demo/signed-manifest.json \
  --sign-key <temp>/key.json
cp benchmarks/raw/asset-demo/signed-manifest.json fixtures/asset-demo/nrea-assets.json
cp benchmarks/raw/asset-demo/nrea-assets.sig.json fixtures/asset-demo/nrea-assets.sig.json
nrea assets verify fixtures/asset-demo \
  --public-key benchmarks/raw/asset-demo/public-key.json \
  --require-signature --json benchmarks/raw/asset-demo/verify-signed.json
rm fixtures/asset-demo/nrea-assets.json fixtures/asset-demo/nrea-assets.sig.json <temp>/key.json
```

Measured output (MEASURED on Windows, release build):

```text
asset manifest 'asset-demo': 5 assets (2566 bytes) -> benchmarks/raw/asset-demo/manifest.json (public: 2, authenticated: 2, private: 1)
signature: unsigned (pass --sign-key to sign)
assets verify 'asset-demo': OK (assets 5: public 2, authenticated 2, private 1; signature: none, trusted: unknown)
  note: Asset manifest is unsigned; integrity only (no authenticity). Use `nrea assets manifest --sign-key` to sign.
asset manifest 'asset-demo': 5 assets (2566 bytes) -> benchmarks/raw/asset-demo/signed-manifest.json (public: 2, authenticated: 2, private: 1)
signature: signed -> benchmarks/raw/asset-demo\nrea-assets.sig.json
assets verify 'asset-demo': OK (assets 5: public 2, authenticated 2, private 1; signature: valid, trusted: yes)
```

Both unsigned and signed manifests have SHA-256
`87ff838584edd26702220042acfc65d88e0702b550926f2131d8e366fbbdcfdb`
(identical bytes across runs). The signed verification report has
`signature_ok: true` and `signature_trusted: true`; the unsigned report has
`signature_present: false` with an integrity-only note. All four commands
returned exit code 0.

The unsigned fixture manifest classifies five files: `README.txt` and
`README.md` as public, `assets/level1.dat` and `config/prod.json` as
authenticated, and `assets/private-design.dat` as private. `verify` succeeds
with integrity-only notes when unsigned, and succeeds with
`signature_trusted: true` when verified with the throwaway public key. Tampering,
missing files, unexpected files, wrong keys, malformed keys, and missing
required signatures fail with exit code 1.

### Encryption-at-rest demo and legacy evidence

The existing raw evidence files
`benchmarks/raw/asset-demo/encrypted-private-design.dat.enc` and
`benchmarks/raw/asset-demo/encryption-demo.json` were produced before the
streaming format became the default. They remain a legacy whole-file JSON
envelope (`magic` `nrea-asset-encrypted`, 760 bytes, 245-byte plaintext,
SHA-256 `7bfb0c7967ac41162474ed4076df748ca98e9302af0070cd2037cfda56b3c1bf`)
and decrypt unchanged with their original throwaway key (not committed) via
the backward-compatible `decrypt_file`/CLI path. They are left untouched as
historical evidence.

New streaming-format demo (MEASURED on Windows, release build, 2026-12-16;
throwaway key generated in a temporary directory outside the repository and
deleted afterwards; no key material committed or printed):

```sh
# Throwaway key outside the repository (deleted afterwards)
nrea assets keygen --out <temp>/asset-encryption.key

# Encrypt the private fixture asset in the default streaming format
nrea assets encrypt fixtures/asset-demo/assets/private-design.dat \
  --output <temp>/private-design.dat.enc \
  --key-file <temp>/asset-encryption.key \
  --json <temp>/encrypt-report.json

# Decrypt to a temporary path and compare with the original
nrea assets decrypt <temp>/private-design.dat.enc \
  --output <temp>/decrypted-private-design.dat \
  --key-file <temp>/asset-encryption.key \
  --json <temp>/decrypt-report.json
```

Measured output (paths shown as `<temp>` placeholders):

```text
wrote asset encryption key <temp>\asset-encryption.key (KEEP SECRET, never commit or ship; AES-256-GCM)
Keep it server-side or offline with a .key suffix (covered by .gitignore), rotate on exposure, and never ship it in release artifacts.
encrypted 'private-design.dat' -> 'private-design.dat.enc': algorithm aes-256-gcm, format stream, plaintext 245 bytes, envelope 576 bytes, chunks 1, aad_sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855, plaintext_sha256 9f9edd3cefc685dfcd73cb5ed4a3c749699fecedf81a8155f11bd72c9ad5dcda
note: encryption at rest only; a client that can decrypt the asset can still be observed at runtime.
decrypted 'private-design.dat.enc' -> 'decrypted-private-design.dat': algorithm aes-256-gcm, format stream, envelope 576 bytes, plaintext 245 bytes, chunks 1, plaintext_sha256 9f9edd3cefc685dfcd73cb5ed4a3c749699fecedf81a8155f11bd72c9ad5dcda, aad_sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

All three commands returned exit code 0. The decrypted file is byte-identical
to the original (`plaintext_sha256` and `decrypted_sha256` both
`9f9edd3cefc685dfcd73cb5ed4a3c749699fecedf81a8155f11bd72c9ad5dcda`, 245
bytes). The streaming header line for this 245-byte file is exactly (the
random `stream_id` differs per run):

```json
{"magic":"nrea-asset-encrypted-stream","schema_version":"1.0","algorithm":"aes-256-gcm","stream_id":"299c3f5a527555db9e1d0b8b2f434056","chunk_size":1048576,"chunk_count":1,"plaintext_bytes":245,"aad_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
```

The 576-byte stream is the 28-byte magic line, that 275-byte header line
(including `\n`), and one chunk record of 12-byte nonce + 245-byte ciphertext
+ 16-byte tag. The `--json` encrypt report recorded `"format": "stream"`,
`"chunks": 1`, `"nonce": null`, `envelope_bytes` 576, and the plaintext/AAD
hashes above; the decrypt report recorded `"format": "stream"`, `"chunks": 1`,
`"envelope_bytes"` 576, `"plaintext_bytes"` 245, and the same hashes. Neither
report contains key material.

Larger temporary-file demo (MEASURED on Windows, release build, 2026-12-16):
a 10,485,883-byte file (10 MiB + 123 bytes) was generated outside the
repository and encrypted/decrypted with the same throwaway key:

```sh
nrea assets encrypt <temp>/big-private.dat \
  --output <temp>/big-private.dat.enc --key-file <temp>/asset-encryption.key
nrea assets decrypt <temp>/big-private.dat.enc \
  --output <temp>/big-private.dec --key-file <temp>/asset-encryption.key
```

```text
encrypted 'big-private.dat' -> 'big-private.dat.enc': algorithm aes-256-gcm, format stream, plaintext 10485883 bytes, envelope 10486500 bytes, chunks 11, aad_sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855, plaintext_sha256 fdcdc3c612f96c8e99929e3816460cd2046c6d22954744bb34dd23beb5c0d0f8
decrypted 'big-private.dat.enc' -> 'big-private.dec': algorithm aes-256-gcm, format stream, envelope 10486500 bytes, plaintext 10485883 bytes, chunks 11, plaintext_sha256 fdcdc3c612f96c8e99929e3816460cd2046c6d22954744bb34dd23beb5c0d0f8, aad_sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

Both commands returned exit code 0; the decrypted file matched the original
SHA-256 (`fdcdc3c612f96c8e99929e3816460cd2046c6d22954744bb34dd23beb5c0d0f8`,
10,485,883 bytes) and the envelope size was 10,486,500 bytes =
10,485,883 plaintext + 11 chunks * 28 bytes overhead + 309 bytes
magic/header (28-byte magic line + 281-byte header line). On that machine
the encrypt/decrypt wall times were 48 ms / 40 ms (single measured run, not a
performance guarantee).

Automated test coverage on this branch: `cargo test -p nrea-assets --lib`
(15 tests, including empty/exact 1 MiB boundary sizes, a 3 MiB + 12,345-byte
4-chunk byte-identical roundtrip, tampered header/nonce/ciphertext/tag,
truncation, trailing bytes, chunk swap/duplication, cross-stream chunk splice
rejection via `stream_id`, partial-output cleanup, and legacy envelope
compatibility) and `cargo test -p nrea-cli --test assets` (12 tests,
including empty and 3 MiB + 123-byte CLI streaming roundtrips, stream
tamper/swap/cleanup exit-code checks, JSON reports, and legacy CLI
decryption). Both passed on Windows in this workspace.
