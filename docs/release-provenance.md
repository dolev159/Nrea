# Signed release provenance (`nrea-release-provenance-v1`)

Status: **experimental local primitive**. `scripts/release_provenance.py` creates and verifies a
small Ed25519-signed statement that binds a release tag, commit SHA, workflow run id, metadata
signer `key_id` and the raw SHA-256 of `nrea-release-metadata.json`. The schema is
[`schemas/release-provenance.schema.json`](../schemas/release-provenance.schema.json).

This is a local signed provenance statement, **not** an OIDC/SLSA build-platform attestation, a
transparency log, or proof that the build environment was uncompromised.

## Statement format

Each statement is strict JSON with exactly:

- `schema`: `nrea-release-provenance-v1`
- `repo`: `dolev159/Nrea`
- `tag`: canonical stable `vMAJOR.MINOR.PATCH`
- `commit`: 40 lowercase hex characters
- `run_id`: 1-32 decimal digits
- `metadata_sha256`: SHA-256 of the raw `nrea-release-metadata.json` bytes
- `key_id`: 16-hex fingerprint prefix of the Ed25519 signer public key (same key as metadata)
- `issued_utc`: strict UTC timestamp
- `signature`: lowercase hex Ed25519 signature over `b"nrea-release-provenance-v1\n"` followed
  by compact, sorted-key ASCII JSON of all fields except `signature`.

## CLI

```bash
python scripts/release_provenance.py sign \
  --assets-dir ./release-assets \
  --tag v0.9.0 --commit 0123456789abcdef0123456789abcdef01234567 --run-id 12345 \
  --metadata ./nrea-release-metadata.json --key ./private.pem \
  --issued-utc 2026-12-01T00:00:00Z --out ./nrea-release-provenance.json

python scripts/release_provenance.py verify \
  --provenance ./nrea-release-provenance.json \
  --metadata ./nrea-release-metadata.json \
  --assets-dir ./release-assets \
  --public-key ./public.pem \
  --require-tag v0.9.0 --require-commit 0123456789abcdef0123456789abcdef01234567 \
  --now 2026-12-15T00:00:00Z --json
```

- `sign` verifies the metadata against the assets and tag with the key derived from `--key`
  before signing, refuses an existing output, and writes outside the assets directory.
- `verify` verifies the provenance signature and metadata against assets, checks tag/commit
  requirements and metadata hash/key_id equality, and accepts `--public-key` or a local
  `nrea-release-keyring-v1` `--keyring` (not both).
- Incomplete/both/neither trust anchors, tampered fields, wrong key, expired metadata or metadata
  hash mismatch fail closed.

## Signed revocation checks

Development verification can also enforce the release metadata revocation policy. Append
`--revocation-list ./revocations.json --revocation-public-key ./revocations.pem` to the
verify command, or use `--revocation-keyring ./revocation-keys.json` **instead of** that
revocation PEM. Keep the existing release trust anchor. Provision the revocation authority
independently and obtain the latest signed list from a trusted channel.

The verifier rejects incomplete trust options, unsigned lists, invalid signatures, lists
outside their validity period, and a revoked release signer or tag. Both documents bind
the same release key and tag. In JSON output, require `valid` and `signed_revocations_checked`
to be true when revocation checking is mandatory. Omitting all revocation options retains
the prior behavior. A valid list is not proof that it is the latest one. No network lookup,
rollback protection or automatic refresh is implied.

## Release workflow integration

The optional owner-key-gated signing step in `.github/workflows/release.yml` passes
`--provenance-out nrea-release-provenance.json --commit "$COMMIT" --run-id "$RUN_ID"` to
`scripts/release_workflow_sign.py`. When no owner key is configured it skips both metadata and
provenance and the release remains unsigned; when configured it verifies and writes both, and
uploads provenance only if produced. No owner key/secrets exist in the repository, so published
releases remain unsigned today.

## Tests

`python scripts/test_release_provenance.py` covers sign/verify roundtrips with PEM and keyring,
tampered fields/metadata, wrong key/trust anchors/requirements, sign validation failures, CLI
failure JSON and optional JSON Schema validation.
