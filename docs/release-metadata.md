# Signed release metadata primitive (`nrea-release-metadata-v1`)

An offline-verifiable JSON document that binds a repository, stable release tag,
signer key ID, validity window and per-asset size/SHA-256 to an Ed25519 signature.
It is a small primitive with tests; it does **not** mean published releases are
signed today.

## Status and scope

In development, supply each value-bearing option once, including signing keys, paths,
verification time, version bounds, revocation inputs and the freshness floor. Repeating
an option, even with the same value or using `--option=value`, fails before the command
reads inputs or writes outputs. `verify --json` reports `valid: false` for duplicates
with well-formed values. Use `keyring --key first.pem --key second.pem` for rotation:
only that command accepts multiple `--key` values. Boolean switches are unchanged.

In the development checkout the shared JSON reader compares the opened file with the
regular file it inspected before reading metadata, keyrings or revocation lists. If a
rotation replaces a file between inspection and open, restart verification with the
reviewed inputs. Keep parent directories trusted and files stationary: this check
does not detect every in-place edit or authenticate a replacement made before inspection.


Development readers recheck the open file and its path after reading metadata, keys,
keyrings, revocations, rollback floors and detached signatures. If identity, size or
modification time changes, stop and restart with reviewed inputs. Keep parent directories
trusted and inputs stationary. These checks are not a lock: they cannot detect every
same-size edit with a restored timestamp or changes after the final check.

- Implemented in [`scripts/release_metadata.py`](../scripts/release_metadata.py) with schema
  [`schemas/release-metadata.schema.json`](../schemas/release-metadata.schema.json) and local
  trusted-key ring schema [`schemas/release-keyring.schema.json`](../schemas/release-keyring.schema.json).
- **Local keyring for rotation.** `verify --keyring <nrea-release-keyring-v1.json>` accepts a
  strict local JSON file with 1-32 trusted Ed25519 public keys sorted by `key_id`; metadata is
  accepted only if its `key_id` matches a trusted entry, and revoking that key ID via a revocation
  list still blocks it. `--revocation-keyring <nrea-release-keyring-v1.json>` similarly verifies
  signed `nrea-revocation-list-v2` lists whose signer key rotates. This supports local
  overlap/rotation of metadata and revocation signing keys; it is not a network key-distribution,
  active/retired validity-window or automatic rotation service.
- **Optional gate in the signed offline installer.** `scripts/install_signed.py --metadata <file>`
  verifies this metadata (with `--publisher-key` or `--metadata-keyring`, optional `--metadata-now`,
  `--revocation-list` plus `--revocation-public-key` for signed v2 lists, and optional
  `--metadata-floor`) before activation. Each desktop binary digest must match the detached
  publisher statement, including the staged host copy. A matching version alone is insufficient.
  Additional signed assets still go through the full directory comparison.
  Tests cover valid/tampered/expired/wrong-tag metadata,
  revoked key IDs/tags, signed v2 revocation freshness/tamper checks, local keyring rotation and
  persisted-floor rollback rejection. `verify-release.sh` optionally verifies local signed metadata
  (`--metadata`, `--metadata-public-key` or `--metadata-keyring`, revocation list and persisted
  floor) before smoke; `verify-release.ps1` also has the same opt-in local metadata/revocation/floor/keyring gate. The default installers still do not consume this metadata yet.
- **Optional owner-key-gated release-workflow step wired.** `.github/workflows/release.yml`
  collects and verifies the six allowlisted assets with `scripts/prepare_release_assets.py`,
  then runs `scripts/release_workflow_sign.py` in the `release-signing` environment. The step
  reads `NREA_RELEASE_METADATA_KEY_PEM` and `NREA_RELEASE_METADATA_PUBLIC_KEY_PEM` from
  environment secrets; if the signing key is absent it prints a skip notice and the release
  remains unsigned, and if signing is configured but verification fails it fails closed before
  upload. When metadata is produced, it is uploaded as `nrea-release-metadata.json` alongside the
  explicit asset allowlist with no `--clobber`. Tests: `scripts/test_release_workflow.py`.
- **Signed revocation list and persisted freshness floor primitives.** `sign-revocations`
  produces a strict Ed25519-signed `nrea-revocation-list-v2` JSON (repo, signer key ID, issue/expiry
  window, sorted revoked key IDs/tags); verification requires a trusted `--revocation-public-key`
  or `--revocation-keyring` (not both), checks key ID/freshness/signature and fails closed. `--floor-file <nrea-metadata-floor-v1.json>`
  persists the highest accepted `(tag, issued_utc, key_id)`; verification rejects metadata below
  the floor and `--update-floor` advances it atomically. Incomplete option combinations fail
  closed: `--revocation-public-key` without `--revocation-list` and `--update-floor` without
  `--floor-file` are rejected. The installer checks `--metadata-floor` before activation and
  records it after activation, and rejects metadata/revocation/floor options without `--metadata`.
- **No owner key is provisioned or committed.** `keygen` exists only to create synthetic test
  keys. Real key generation, custody, protected-environment secrets/approval and publishing a
  signed release remain an owner action; until then published releases must not be described as
  signed.
- No network access and no execution of assets: `sign` hashes regular files, `verify` hashes
  regular files and checks signatures. Nothing is downloaded, run, installed or released.
- In a development checkout, `python scripts/validate-schemas.py` checks the schema itself.
  To check a document, run `python scripts/validate-schemas.py "$WORK/release-metadata.json"`
  with `jsonschema` installed. The recognized filenames are `release-metadata.json` and
  `nrea-release-metadata.json`. Both use the bounded JSON reader, schema and structural
  checks (including calendar dates, asset order and tag/version agreement). Missing or
  invalid inputs with these names count as failures. A renamed file may not be selected:
  check the `checked` count. This does **not** verify a signature, publisher, current
  validity or asset contents. Use `release_metadata.py verify` for those checks.

## Format

The signature is **embedded** in the metadata document as 128 lowercase hex characters
(Ed25519). Detached signatures are not produced by this primitive.

```json
{
  "schema": "nrea-release-metadata-v1",
  "repo": "dolev159/Nrea",
  "tag": "v0.9.0",
  "version": "0.9.0",
  "key_id": "0123456789abcdef",
  "issued_utc": "2026-12-01T00:00:00Z",
  "expires_utc": "2027-01-01T00:00:00Z",
  "assets": [
    {
      "name": "nrea-linux-x86_64",
      "size": 123456,
      "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }
  ],
  "signature": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

- `repo` is fixed to `dolev159/Nrea`.
- `tag` is a canonical stable `vMAJOR.MINOR.PATCH` tag (no leading zeros except `0`, no
  prerelease/build suffix; the same rule as `release_checks.stable_version`). `version` is
  exactly `tag` without the leading `v`.
- `key_id` is the first 16 lowercase hex characters of SHA-256 over the raw 32-byte Ed25519
  public key. It identifies a key; it is not a substitute for verifying the signature.
- `issued_utc` and optional `expires_utc` use strict UTC form `YYYY-MM-DDTHH:MM:SSZ` with a real
  calendar date/time. If present, `expires_utc` must be later than `issued_utc`.
- `assets` has 1 to 64 entries, strictly sorted ascending by `name` with no duplicates. Each
  entry has exactly `name`, `size` and lowercase `sha256`. Sizes are positive integers up to
  128 MiB. Names are single safe file names (ASCII letters, digits, `.`, `_`, `-`; no path
  separators, absolute paths, `..`, leading dots, trailing dots, spaces or Windows reserved
  device names such as `CON` or `COM1`).
- Unknown or missing fields are rejected. JSON metadata is bounded to 4 MiB, key files to
  16 KiB, and the parser rejects duplicate keys, UTF BOMs, non-finite numbers, invalid UTF-8,
  trailing data and non-object roots.

### Canonical signed bytes

The signature covers the UTF-8/ASCII bytes:

```text
nrea-release-metadata-v1\n
```

followed by compact, sorted-key JSON (`separators=(',', ':')`, `ensure_ascii=True`) of the
object containing `schema`, `repo`, `tag`, `version`, `key_id`, `issued_utc`, optional
`expires_utc`, and `assets` (each entry `name`, `size`, `sha256`) **without** `signature`.
Keys are sorted and assets are already required to be sorted, so the signed bytes are
deterministic and independent of JSON formatting or object key insertion order.

## CLI

Requires Python 3 with the `cryptography` package for key loading/signing/verification.
Commands never touch the network and never execute assets.

### Generate a synthetic test key pair

```bash
python scripts/release_metadata.py keygen --out-dir "$WORK/test-key"
```

Writes `private.pem`, `private.json`, `public.pem` and `public.json` into a new or empty
directory, refuses to overwrite files, and prints a JSON summary with `key_id` and `files`.
Private files are created with mode `0600` where the platform honors it. Treat the JSON
private key file and PEM as sensitive test material; never commit real signing keys.

### Build a trusted keyring

```bash
python scripts/release_metadata.py keyring \
  --key "$WORK/old-key/public.pem" \
  --key "$WORK/new-key/public.json" \
  --out "$WORK/release-keyring.json"
```

Writes a canonical `nrea-release-keyring-v1` JSON with unique keys sorted by `key_id`
(1-32 keys), refuses duplicates or an existing output file, and accepts PEM or `keygen`
public JSON inputs. Use it for manual metadata signing-key rotation overlap; it does not
distribute keys or revoke old keys by itself.

### Sign metadata

```bash
python scripts/release_metadata.py sign \
  --assets-dir "$WORK/assets" \
  --tag v0.9.0 \
  --key "$WORK/test-key/private.pem" \
  --issued-utc 2026-12-01T00:00:00Z \
  --expires-utc 2027-01-01T00:00:00Z \
  --out "$WORK/release-metadata.json"
```

- `--key` accepts an unencrypted PKCS#8 Ed25519 private key PEM or a `keygen` private JSON
  file. Encrypted/unsupported keys are rejected.
- `--assets-dir` must be a real directory (not a symlink/reparse point) containing only
  regular, safely named files. Every file in the directory becomes an asset; subdirectories,
  symlinks and empty files are rejected. `--out` and `--key` must be outside the assets
  directory, and `--out` must not already exist.
- `--issued-utc` defaults to the current UTC time; `--expires-utc` is optional.
- Output JSON is written deterministically with sorted keys and sorted assets.

### Sign both offline installer inputs (development)

On an approved, immutable local release set, use `--bundle-dir` **instead of** `--out`.
In the development checkout, bundle signing and Bash release verification recheck each
checksum file when reopening it for parsing. They reject links, non-regular files and
identity changes between inspection and open, then compare the bytes with the inventory
digest. This does not lock the directory; keep it private and stable throughout.
The asset directory must contain exactly the Linux, macOS and Windows binaries and their
matching checksum files. The same digest inventory feeds both signing formats. Keep the
key and the new or empty output directory outside the asset directory and repository.

```bash
python3 -I scripts/release_metadata.py sign --assets-dir "${APPROVED_DIR:?}" \
  --tag "${APPROVED_TAG:?}" --key "${SIGNING_KEY_FILE:?}" --bundle-dir "${PAIR_DIR:?}"
```

Supply `release.sig` to `install_signed.py --signature` and `nrea-release-metadata.json`
to `--metadata`, along with an independently trusted public PEM, release tag and minimum
version. The detached statement covers the binaries; JSON additionally covers the exact
sidecar bytes and validity window. Only use both outputs after success. Creation is exclusive
with best-effort cleanup, not an atomic transaction across files. In the development checkout,
the writer checks the opened file and parent identities before reporting success or attempting
cleanup. A replacement may remain after failure. Keep the output parent private and stable;
these checks cannot lock out another writer. Inspect any leftovers and retry in a fresh
directory, never by reusing an incomplete bundle. This command does not
publish anything or change the release workflow. Test with
`python scripts/test_release_metadata.py BundleSigningTests -v`.

### Verify metadata

```bash
python scripts/release_metadata.py verify \
  --metadata "$WORK/release-metadata.json" \
  --assets-dir "$WORK/assets" \
  --public-key "$WORK/test-key/public.pem" \
  --min-tag v0.9.0 \
  --now 2026-12-15T00:00:00Z \
  --json
```

- `--public-key` accepts an Ed25519 SubjectPublicKeyInfo PEM or a `keygen` public JSON file;
  alternatively `--keyring <nrea-release-keyring-v1.json>` trusts any listed `key_id` (not both).
  For signed revocation lists, use `--revocation-public-key` or `--revocation-keyring` (not both).
- `--now` is optional (defaults to the current UTC clock) and is intended for deterministic
  tests; it must use the same strict UTC form.
- `--max-validity-days 31` (example policy) requires a signed `expires_utc` and limits
  **the entire interval from issuance to expiry**, not just the time remaining. Exactly
  the requested number of UTC days is allowed; verification at expiry still fails.
  Use a positive decimal integer without leading zeros (at most seven digits). On success
  the JSON receipt includes `max_validity_days`. Policy failure leaves the floor untouched.
  This applies only to the offline `verify` command and its release metadata, not to
  revocation lists or installers. Without the option, expiry remains optional. The cap
  does not replace a trusted clock, a minimum tag or rollback protection.
- `--min-tag` is optional. When supplied it must be a canonical stable tag and the metadata
  tag must be greater than or equal to it (numeric `(major, minor, patch)` comparison).
- `--json` prints a JSON report (`valid`, `schema`, `repo`, `tag`, `version`, `key_id`,
  `issued_utc`, optional `expires_utc`, `assets`, `min_tag`, `checked_utc`) and on failure
  prints `{"valid": false, "error": "..."}` instead of a human-readable message.
- Exit codes: `0` success; `1` any verification/signing/key/IO/schema failure; `2` invalid CLI
  usage from `argparse`.

### Signed revocation list (v2)

Use a separate test authority in a fresh scratch directory. Never replace a real policy
with this empty example. In the development CLI, `--revocation-public-key` requires
`--revocation-list`, and `--update-floor` requires `--floor-file`. An incomplete policy
returns an error before writing the floor. The JSON fields `revocation_checked`,
`revocation_signed` and `checked_utc` describe the same verification, without reopening
the policy file to produce the report.

```bash
python scripts/release_metadata.py keygen --out-dir "$WORK/revocation-key"
printf '%s\n' '{"schema":"nrea-revocation-list-v1","revoked_tags":[]}' > "$WORK/revocations-v1.json"
python scripts/release_metadata.py sign-revocations \
  --revocations "$WORK/revocations-v1.json" \
  --key "$WORK/revocation-key/private.pem" \
  --issued-utc 2026-12-01T00:00:00Z \
  --expires-utc 2027-01-01T00:00:00Z \
  --out "$WORK/revocations-v2.json"

python scripts/release_metadata.py verify \
  --metadata "$WORK/release-metadata.json" \
  --assets-dir "$WORK/assets" \
  --public-key "$WORK/test-key/public.pem" \
  --revocation-list "$WORK/revocations-v2.json" \
  --revocation-public-key "$WORK/revocation-key/public.pem" \
  --now 2026-12-15T00:00:00Z --json
```

`sign-revocations` accepts an `nrea-revocation-list-v1` JSON (`revoked_key_ids`/`revoked_tags`)
and emits a canonical signed `nrea-revocation-list-v2` document (sorted entries, repo
`dolev159/Nrea`, signer `key_id`, `issued_utc`, optional `expires_utc`, embedded Ed25519
signature). A v2 list is accepted only with a trusted revocation public key; missing key, wrong
key ID, future-issued list, expired list, malformed/unsorted entries, unknown/missing fields or
signature mismatch fail closed. Unsigned v1 lists remain accepted only when no revocation public
key is supplied (local caller-supplied mode). This is a local file primitive, not a network
revocation service or transparency log.

### Concurrent floor updates

Development checkout: before publishing a freshness floor, the writer takes an exclusive
sibling directory lock named `.<floor-name>.update-lock` and checks the latest state again.
A competing writer fails rather than replacing a newer decision with a stale one. Use one
canonical local path and a private parent. This coordinates cooperating writers only and
does not make installing a binary and recording the floor a single transaction.

If an update fails, check the installed binary and persisted floor before retrying. After
an interruption, stop all writers and confirm the trusted state independently. Only then
remove an empty stale lock with `rmdir`. Never delete the floor to clear a lock.
Run `python scripts/test_release_metadata.py -k floor_writer` for the concurrency controls.

### Persisted freshness floor

```bash
python scripts/release_metadata.py verify \
  --metadata "$WORK/release-metadata.json" \
  --assets-dir "$WORK/assets" \
  --public-key "$WORK/test-key/public.pem" \
  --floor-file "$STATE/metadata-floor.json" --update-floor --json
```

The strict `nrea-metadata-floor-v1` JSON records exactly `schema`, `repo`, `tag`, `issued_utc`
and `key_id`. With `--floor-file` and without `--update-floor`, a missing/malformed floor or
metadata whose tag is below the floor, whose `issued_utc` is older than the floor, or whose
`key_id` differs for the same tag/issued pair fails closed. `--update-floor` checks any existing
floor first and writes the new floor atomically (regular file, no symlink/reparse point). The
caller must protect the floor file and clock; this is a local rollback/freeze control, not an
independent trusted timestamp or append-only transparency ledger.

### Recovering an interrupted installer floor update

The development signed installer writes its accepted-version record and activates the
binary **before** updating the separate `--metadata-floor` file. These writes are not
one transaction. If the installer reports activation followed by a freshness floor
error, it exits unsuccessfully but the new binary is already in place. Do not run it.
Check the protected floor location and its permissions. Do not delete or lower either
record. Retry the same release with all original checks and a current trusted revocation
policy. If the release is now revoked or the floor has advanced past it, stop and obtain
a valid update. A local backup restore does not lower the accepted version or metadata
floor and is not a fresh publisher verification.

## Fail-closed checks

`verify` rejects (exit 1) on:

- wrong or malformed public key, `key_id` that does not match the trusted public key, or
  malformed key JSON/PEM;
- invalid/unsupported schema, repository, tag, version (`version != tag[1:]`), or `min_tag`;
- signature mismatch or malformed signature encoding;
- metadata issued in the future relative to `--now`, metadata at/after `expires_utc`, or
  `expires_utc <= issued_utc`;
- malformed, oversized, duplicate-key, BOM, non-finite, non-UTF-8 or trailing-data JSON;
- unsafe asset names/paths, unsorted/duplicate assets, invalid sizes or hashes;
- missing asset, extra asset, asset size mismatch, or asset SHA-256 mismatch;
- symlinks, reparse points, subdirectories or non-regular entries in the assets directory;
- for revocation lists: unsupported schema, unknown/missing/duplicate/malformed entries, missing
  trusted revocation key for v2, key ID mismatch, future-issued/expired v2 list, unsorted v2
  entries or signature mismatch;
- for freshness floors: missing (when required), malformed/unknown fields, symlink/reparse or
  non-regular floor, metadata tag/issued_utc below the floor, or key_id conflict.

`sign` also rejects invalid tags/timestamps, empty or unsafe asset directories, encrypted or
mismatched private keys, existing output files, and outputs or keys placed inside the assets
directory.

### Unknown field diagnostics

On the development checkout, verification rejects unknown top-level fields in metadata,
revocation lists, provenance and ledger entries without printing those field names. This
also applies when signing a revocation list. Compare a private copy with the appropriate
schema rather than pasting untrusted input into public logs. The CLI still identifies missing
required fields from its own schema. Other errors can contain filenames or paths, so this is
not general log redaction.

## Limitations

This is an offline metadata primitive, not a complete release-security system:

- **Owner-key-gated workflow only; default installers do not consume it.** The release workflow
  has an optional owner-key-gated signing step, but no owner key/secrets exist and no published
  release is signed with it yet. `verify-release.sh` and `verify-release.ps1` optionally consume signed metadata/revocation/floor/keyring
  files when explicitly passed; default installers still do not consume metadata. No public transparency log or external timestamping is included.
- **Local ledger only, no public transparency log.** `scripts/release_ledger.py` provides a local signed append-only hash-chained ledger for metadata/revocation digests (see `docs/release-ledger.md`); there is no gossip, witness cosigning, public append-only service or inclusion proof.
- **Local revocation and local metadata keyring only, no key rotation service.** Signed `nrea-revocation-list-v2` and unsigned
  v1 lists are caller-supplied local files; there is no network revocation service, transparency
  log, automatic rotation or network key distribution. The local `nrea-release-keyring-v1` file
  lists trusted metadata/revocation keys for manual rotation overlap; it has no active/retired
  validity windows or online update. Key custody (passphrase/KMS/HSM, OS permissions)
  remains an operator responsibility. `key_id` is only a 16-hex-character fingerprint prefix for
  identification and mismatch detection.
- **Replay/rollback protection is local and caller-controlled.** `--min-tag` is caller-supplied;
  `--floor-file` persists the accepted `(tag, issued_utc, key_id)` floor locally and rejects
  regressions, but the floor file itself must be protected by the operator, and clock rollback
  or a frozen older validly signed document is not prevented without an independent trusted
  ledger/timestamp. Metadata with no `expires_utc` never expires.
- **No claim about the assets themselves.** Verification proves only that the listed bytes
  matched the signed metadata at check time. It does not prove build provenance, platform
  truth, malware absence, code-signing/notarization, or that the signer's key was uncompromised.
- **Local files only.** The tool does not download metadata/keys, does not execute assets,
  and does not protect against a compromised local account or malicious local files changed
  concurrently between hashing steps.
- No absolute protection is claimed. Treat a nonzero exit as failure and do not fall back to
  weaker checks after a verification failure.

## Tests

```bash
python -m unittest scripts.test_release_metadata -v
```

The tests use synthetic keys and temporary directories only; 31 tests cover canonical
determinism, sign/verify roundtrips (PEM and JSON keys), tampered assets/tag/size/hash, wrong
key and `key_id` mismatch, expiry/future-issued windows, malformed/duplicate/BOM/oversized
JSON, missing/extra assets, `--min-tag` floor, signed v2 revocation signing/freshness/tamper
checks, persisted freshness-floor rollback/update checks, local keyring rotation/validation/builder, revocation keyring rotation,
CLI exit codes, path/name hygiene, and optional JSON Schema validation. See also the G2 release-security audit notes in
[`docs/release-security-audit.md`](release-security-audit.md) and the existing signed
verification path in [`docs/release-verification.md`](release-verification.md).

## Local key and floor inputs

On the development checkout, metadata PEM and JSON key files and the local freshness
floor must still identify the inspected regular file when opened. A replacement causes
failure before parsing. Where supported, the open also refuses a final symlink and uses
nonblocking mode so a substituted pipe cannot stall verification. A missing floor during
initial enrollment is different from a floor disappearing after inspection.

Keep these files in private, stable directories. This check does not prevent in-place writes,
protect untrusted parent directories or serialize floor updates. Use one writer per floor.
Exercise replacement and key size controls with `python scripts/test_release_metadata.py PolicyInputTests`.
