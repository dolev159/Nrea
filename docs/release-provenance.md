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
- `run_id`: a positive decimal string of 1-32 ASCII digits, without leading zeros (development verifier)
- `metadata_sha256`: SHA-256 of the raw `nrea-release-metadata.json` bytes
- `key_id`: 16-hex fingerprint prefix of the Ed25519 signer public key (same key as metadata)
- `issued_utc`: strict UTC timestamp. Development verification accepts the statement at
  this instant or later, never earlier, even if the signed metadata is already valid.
  The same instant is used to evaluate both documents and to populate `checked_utc`.
  Keep the verifier clock trustworthy. `--now` is for controlled offline replay, not a
  way to establish current validity. This is not a trusted timestamp or rollback floor.
- `signature`: lowercase hex Ed25519 signature over `b"nrea-release-provenance-v1\n"` followed
  by compact, sorted-key ASCII JSON of all fields except `signature`.

## CLI

Development checkout: supply each value option exactly once when used, including trust
anchors, time, paths and release pins. Repeating one (even with the same value or the
`--option=value` spelling) fails before signing or verification. Fix the invoking wrapper
rather than appending an override. With `verify --json`, check the exit status and `valid`.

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
  --require-run-id 12345 --now 2026-12-15T00:00:00Z --json
```

- `sign` verifies the metadata against the assets and tag with the key derived from `--key`
  before signing, refuses an existing output, and writes outside the assets directory.
- `verify` verifies the provenance signature and metadata against assets, checks tag/commit
  requirements and metadata hash/key_id equality, and accepts `--public-key` or a local
  `nrea-release-keyring-v1` `--keyring` (not both).
- Incomplete/both/neither trust anchors, tampered fields, wrong key, expired metadata or metadata
  hash mismatch fail closed.

## Metadata snapshot

Development checkout: signing and verification hash the same bounded bytes used to
validate metadata, not a second read of the path. Reformatting otherwise valid JSON
changes its raw digest. The release helper also compares the verified digest with the
bytes it generated before creating provenance. Keep inputs in private, stable directories:
the check does not lock files, attest a runner or prevent later replacement. Reverify
after transfer and before use.

In development checkouts, `--require-run-id` compares one exact decimal string with the
signed **release** workflow run ID. Obtain the value independently, not from the document being
checked or a separate receipt collection job. Omission retains the previous report-only behavior.
Signing and verification reject zero and padded IDs, even when a signature covers that
exact spelling. Do not trim or edit signed evidence. If an older statement uses such an
ID, independently check the original run and request a newly signed statement.
The run ID does not distinguish reruns of that workflow run or prove builder identity. Use the
real current time in production; the fixed time above is for fixture replay only.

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

Development: both `verify-all` entry points require the standalone provenance suite.
Install `cryptography` and `jsonschema` before replay. Run `python scripts/test_provenance_gate.py`
for the harness contract. Review the [fixture clock fix](https://github.com/dolev159/Nrea/pull/137)
together with this change. The [CI proposal](proposals/provenance-tests.patch) is not active;
its signed-tests environment runs signature tests but skips schema coverage without `jsonschema`.

`python scripts/test_release_provenance.py` covers sign/verify roundtrips with PEM and keyring,
tampered fields/metadata, wrong key/trust anchors/requirements, sign validation failures, CLI
failure JSON and optional JSON Schema validation.
