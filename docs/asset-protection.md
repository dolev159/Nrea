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
   keygen`, `nrea assets encrypt`, `nrea assets decrypt`). Encryption at rest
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
  custom cryptography is implemented by NREA.
- **Key:** 32 random bytes (256 bits) generated from the operating system
  CSPRNG through the crate's `getrandom` path.
- **Nonce:** a fresh random 96-bit (12-byte) nonce is generated for every
  `encrypt` call and stored in the envelope. Never reuse a key/nonce pair;
  GCM nonce reuse is catastrophic, so do not hand-edit envelopes or reuse a
  key for an externally chosen nonce. With random 96-bit nonces, NIST SP
  800-38D bounds a key to at most 2^32 messages; rotate keys well before that.
- **Tag:** 128-bit GCM authentication tag, appended to the ciphertext inside
  the hex-encoded `ciphertext` field. Decryption verifies the tag before any
  plaintext is written; a wrong key, wrong AAD, or modified nonce/ciphertext/
  tag fails closed.
- **Associated data (AAD):** optional UTF-8 string supplied with `--aad` on
  both encrypt and decrypt (for example an asset path and version). AAD is
  authenticated but not encrypted; it must match exactly at decryption.

### Commands

```sh
# 1. Generate a throwaway or per-environment asset encryption key (once).
#    Use a .key suffix: .gitignore already ignores *.key.
nrea assets keygen --out /secure/path/asset-encryption.key

# 2. Encrypt a private asset at rest (never overwrites an existing output).
nrea assets encrypt ./private-storage/assets/private-design.dat \
  --output ./private-storage/assets/private-design.dat.enc \
  --key-file /secure/path/asset-encryption.key \
  --aad "assets/private-design.dat:v1"

# 3. Decrypt to a new path (never overwrites an existing output).
nrea assets decrypt ./private-storage/assets/private-design.dat.enc \
  --output /secure/tmp/private-design.dat \
  --key-file /secure/path/asset-encryption.key \
  --aad "assets/private-design.dat:v1"
```

`--aad` is optional; if omitted, the associated data is empty. Encrypt and
decrypt must use the same AAD.

- **Exit codes:** `0` success; `1` authentication or envelope-format failure
  (wrong key, wrong AAD, tampered ciphertext/nonce/tag, malformed or
  unsupported envelope); `2` usage or IO error (missing input/key, malformed
  key file, existing output path, same input and output, size limit).
- **No overwrite:** `keygen`, `encrypt`, and `decrypt` refuse to overwrite an
  existing output path. Key files use `create_new` (O_EXCL semantics) with
  `0600` permissions on Unix, so an existing key path is never replaced even
  under a local race; decrypted output is created exclusively with `0600` on
  Unix. Failed decrypts do not create an output file.
- **Bounded whole-file mode:** input plaintext is capped at 256 MiB
  (`MAX_ASSET_ENCRYPT_BYTES`) with a clear error. The file is read into
  memory, encrypted/decrypted in one shot, and written; there is no streaming
  AEAD. Because the envelope is JSON with hex ciphertext, both the plaintext
  and the roughly 2x-larger envelope are held in memory. Split or pre-compress
  larger assets, or use a dedicated streaming encryption tool.
- **Input checks:** inputs must be regular files; symlinks/reparse points and
  directories are rejected. Keys are never printed to stdout or stderr.

### Encrypted asset envelope format

Encrypting writes a versioned JSON envelope (`schema_version` `1.0`):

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
  the envelope, so track which key encrypted which asset yourself.
- **Keep the manifest separate.** Encrypting an asset changes its bytes, so
  rebuild `nrea assets manifest` after encrypting if the encrypted envelope is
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
  history is out of scope.
- **Whole-file, bounded, non-streaming.** Files above 256 MiB are rejected;
  memory use is proportional to the plaintext plus the hex JSON envelope.
- **Metadata is not encrypted.** The envelope reveals nonce, AAD digest,
  ciphertext length, algorithm, and schema version.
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

### Encryption-at-rest demo

The encrypted evidence file
`benchmarks/raw/asset-demo/encrypted-private-design.dat.enc` was produced from
`fixtures/asset-demo/assets/private-design.dat` with a throwaway key generated
in a temporary directory outside the repository and deleted after the run (the
key is never committed). Metadata-only evidence is in
`benchmarks/raw/asset-demo/encryption-demo.json` (algorithm, sizes, hashes,
nonce, and AAD digest; no key material).

```sh
# Throwaway key outside the repository (deleted afterwards)
nrea assets keygen --out <temp>/asset-encryption.key

# Encrypt the private fixture asset into raw evidence
nrea assets encrypt fixtures/asset-demo/assets/private-design.dat \
  --output benchmarks/raw/asset-demo/encrypted-private-design.dat.enc \
  --key-file <temp>/asset-encryption.key

# Decrypt to a temporary path and compare with the original
nrea assets decrypt benchmarks/raw/asset-demo/encrypted-private-design.dat.enc \
  --output <temp>/decrypted-private-design.dat \
  --key-file <temp>/asset-encryption.key
```

Measured output (MEASURED on Windows, release build, 2026-12-16):

```text
wrote asset encryption key <temp>\asset-encryption.key (KEEP SECRET, never commit or ship; AES-256-GCM)
Keep it server-side or offline with a .key suffix (covered by .gitignore), rotate on exposure, and never ship it in release artifacts.
encrypted 'private-design.dat' -> 'encrypted-private-design.dat.enc': algorithm aes-256-gcm, plaintext 245 bytes, envelope 760 bytes, nonce f119cd7e9435a7399472d723, aad_sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855, plaintext_sha256 9f9edd3cefc685dfcd73cb5ed4a3c749699fecedf81a8155f11bd72c9ad5dcda
note: encryption at rest only; a client that can decrypt the asset can still be observed at runtime.
decrypted 'encrypted-private-design.dat.enc' -> 'decrypted-private-design.dat': algorithm aes-256-gcm, plaintext 245 bytes, plaintext_sha256 9f9edd3cefc685dfcd73cb5ed4a3c749699fecedf81a8155f11bd72c9ad5dcda, aad_sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

All three commands returned exit code 0. The decrypted file is byte-identical
to the original (`plaintext_sha256` and `decrypted_sha256` both
`9f9edd3cefc685dfcd73cb5ed4a3c749699fecedf81a8155f11bd72c9ad5dcda`, 245
bytes). The encrypted envelope is 760 bytes with SHA-256
`7bfb0c7967ac41162474ed4076df748ca98e9302af0070cd2037cfda56b3c1bf`; the
envelope contains only the hex ciphertext plus metadata and does not contain
the plaintext or the key.
