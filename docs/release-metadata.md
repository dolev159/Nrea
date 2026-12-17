# Signed release metadata primitive (`nrea-release-metadata-v1`)

An offline-verifiable JSON document that binds a repository, stable release tag,
signer key ID, validity window and per-asset size/SHA-256 to an Ed25519 signature.
It is a small primitive with tests; it does **not** mean published releases are
signed today.

## Status and scope

- Implemented in [`scripts/release_metadata.py`](../scripts/release_metadata.py) with schema
  [`schemas/release-metadata.schema.json`](../schemas/release-metadata.schema.json).
- **Optional installer gate.** `scripts/install_signed.py --metadata <file>`
  now verifies this metadata (with `--publisher-key`, optional `--metadata-now` and optional
  `--revocation-list <nrea-revocation-list-v1.json>`) before activation; tests cover
  valid/tampered/expired/wrong-tag metadata and revoked key IDs/tags.
- **Development Bash verifier:** [verify-release.sh --metadata](release-verification.md#verify-workflow-metadata-before-smoke)
  checks the downloaded set before smoke. The offline `verify` command accepts `--expected-tag`
  to require an exact match in addition to `--min-tag`. PowerShell and the default installers
  do not consume this metadata.
- **Optional owner-key-gated release-workflow step wired.** `.github/workflows/release.yml`
  collects and verifies the six allowlisted assets with `scripts/prepare_release_assets.py`,
  then runs `scripts/release_workflow_sign.py` in the `release-signing` environment. The step
  reads `NREA_RELEASE_METADATA_KEY_PEM` and `NREA_RELEASE_METADATA_PUBLIC_KEY_PEM` from
  environment secrets; if the signing key is absent it prints a skip notice and the release
  remains unsigned, and if signing is configured but verification fails it fails closed before
  upload. When metadata is produced, it is uploaded as `nrea-release-metadata.json` alongside the
  explicit asset allowlist with no `--clobber`. Tests: `scripts/test_release_workflow.py`.
- **No owner key is provisioned or committed.** `keygen` exists only to create synthetic test
  keys. Real key generation, custody, protected-environment secrets/approval and publishing a
  signed release remain an owner action; until then published releases must not be described as
  signed.
- No network access and no execution of assets: `sign` hashes regular files, `verify` hashes
  regular files and checks signatures. Nothing is downloaded, run, installed or released.
- The schema is validated by the tests when the optional `jsonschema` package is available.
  `python scripts/validate-schemas.py` still passes, but that script does not auto-load this
  new schema file; wiring it into that script is a separate change.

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

- `--public-key` accepts an Ed25519 SubjectPublicKeyInfo PEM or a `keygen` public JSON file.
- `--now` is optional (defaults to the current UTC clock) and is intended for deterministic
  tests; it must use the same strict UTC form.
- `--min-tag` is optional. When supplied it must be a canonical stable tag and the metadata
  tag must be greater than or equal to it (numeric `(major, minor, patch)` comparison).
- `--json` prints a JSON report (`valid`, `schema`, `repo`, `tag`, `version`, `key_id`,
  `issued_utc`, optional `expires_utc`, `assets`, `min_tag`, `checked_utc`) and on failure
  prints `{"valid": false, "error": "..."}` instead of a human-readable message.
- Exit codes: `0` success; `1` any verification/signing/key/IO/schema failure; `2` invalid CLI
  usage from `argparse`.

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
- symlinks, reparse points, subdirectories or non-regular entries in the assets directory.

`sign` also rejects invalid tags/timestamps, empty or unsafe asset directories, encrypted or
mismatched private keys, existing output files, and outputs or keys placed inside the assets
directory.

## Limitations

This is an offline metadata primitive, not a complete release-security system:

- **Not integrated** into the published release workflow or installers. No release artifact
  is signed with it yet; no transparency log, append-only ledger or external timestamping is
  included.
- **No revocation or key rotation.** A compromised key cannot be revoked by this format;
  keyring/rotation/revocation workflows and key custody (passphrase/KMS/HSM, OS permissions)
  are operator responsibilities and are not provided here. `key_id` is only a 16-hex-character
  fingerprint prefix for identification and mismatch detection.
- **Replay/rollback is only bounded by what the caller supplies.** `--min-tag` is a
  caller-supplied floor; this tool does not persist, fetch or prove the floor. Metadata with no
  `expires_utc` never expires, and expiry/future checks depend on the local clock (including
  `--now`), so clock rollback or a frozen older validly signed document is not prevented
  without an independent trusted floor/ledger.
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

The tests use synthetic keys and temporary directories only; they cover canonical
determinism, sign/verify roundtrips (PEM and JSON keys), tampered assets/tag/size/hash, wrong
key and `key_id` mismatch, expiry/future-issued windows, malformed/duplicate/BOM/oversized
JSON, missing/extra assets, `--min-tag` floor, CLI exit codes, path/name hygiene, and optional
JSON Schema validation. See also the G2 release-security audit notes in
[`docs/release-security-audit.md`](release-security-audit.md) and the existing signed
verification path in [`docs/release-verification.md`](release-verification.md).
