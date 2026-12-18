# Local signed release transparency ledger

Status: **experimental local primitive**. `scripts/release_ledger.py` maintains a local
append-only JSONL ledger of release metadata (and optional revocation-list digests), with a
hash chain and per-entry Ed25519 signatures. It is not a public transparency log, timestamp
authority or network service; the ledger and signer key are operator-controlled local files.

## Entry format

Each line is one strict compact JSON object (`nrea-transparency-ledger-entry-v1`) with:

- `sequence` (contiguous integer starting at 1), `prev_hash` (SHA-256 of the previous entry,
  64 zeros for entry 1) and `entry_hash` (SHA-256 of the canonical entry including its signature);
- `recorded_utc`, `kind: "release-metadata"`, `signer_key_id` (ledger signer) and
  `subject_key_id` (metadata signer key ID);
- `artifact_sha256` (raw metadata file SHA-256), `tag`, `issued_utc`, optional `expires_utc`,
  optional `revocation_list_sha256` (raw revocation list file SHA-256);
- `signature`: Ed25519 over `b"nrea-transparency-ledger-entry-v1\n"` plus the canonical
  sorted-key compact ASCII JSON of all fields except `signature` and `entry_hash`.

The ledger file is bounded (16 MiB, 100,000 entries, 8 KiB per entry), strict UTF-8/JSONL with
no BOM, blank lines, padding or trailing-data tolerance; entries must be regular files (no
symlink/reparse points), sequences contiguous, `prev_hash` linked, `recorded_utc` monotonic
non-decreasing and every signature valid under the supplied trusted public key.

## Commands

```bash
python scripts/release_ledger.py append \
  --ledger ./transparency.jsonl --create \
  --metadata ./nrea-release-metadata.json \
  --revocations ./revocations-v2.json --revocations-public-key ./revocation-public.pem \
  --key ./ledger-private.pem --recorded-utc 2026-12-17T22:00:00Z

python scripts/release_ledger.py verify \
  --ledger ./transparency.jsonl --public-key ./ledger-public.pem \
  --metadata ./nrea-release-metadata.json --revocations ./revocations-v2.json \
  --require-latest --json
```

- `append` verifies the existing chain with the same ledger key before appending (requires
  `--create` when the ledger does not exist; refuses `--create` on an existing ledger), validates
  metadata structure, hashes raw metadata/revocation bytes and (when a revocation list is
  supplied) verifies it with `--revocations-public-key` for signed v2 lists. Writes atomically
  (temp file + fsync + replace) and preserves all previous bytes.
- `verify` checks the full chain and signatures, then optionally proves the supplied metadata
  file (and revocation list digest) is recorded; `--require-latest` additionally requires
  `--metadata` and a head matching **both** files if revocations are supplied.
  On append, `--revocations-public-key` requires `--revocations`.
  Without `--require-latest`, a historical entry containing the pair is sufficient. `--json` emits
  `nrea-transparency-ledger-report-v1` or `{"valid": false, "error": ...}`.
- Exit codes: `0` success, `1` any validation/signature/IO failure, `2` CLI usage.

## Check an independently approved snapshot

For an exact handoff, obtain the full `head_hash` from the approving operator over a trusted
channel, separate from the transferred ledger. Use the complete lowercase digest, not the
abbreviated append output. The verifier checks the chain and signatures as usual, then compares
the head against the pin:

```bash
python scripts/release_ledger.py verify \
  --ledger ./transparency.jsonl --public-key ./ledger-public.pem \
  --expected-head "${APPROVED_HEAD:?}" --json
```

A valid earlier snapshot **and** an extended chain fail this exact comparison. Approve a new
pin after reviewing an append. Never derive the expected value from the file being checked.
Combine this option with `--metadata`, `--revocations` and `--require-latest` for a specific
artifact pair. Membership is not publisher authentication: verify the metadata signature,
asset bytes and revocation policy separately with [release metadata](release-metadata.md).

## Honest limits

This ledger proves local consistency and that an artifact was recorded under a trusted ledger
key; it does not prevent a compromised operator from deleting the whole file, maintaining a
forked ledger, rolling back the file together with the clock, or withholding newer entries.
There is no gossip, witness cosigning, public append-only service, timestamp authority,
revocation publication, key rotation or transparency-log inclusion proof. Revocation lists are
bound by SHA-256 digest; ledger entries record release metadata and optional revocation digests,
not standalone revocation events.

## Tests

```bash
python scripts/test_release_ledger.py
```

Tests cover exact checkpoint matching, repeated metadata with different revocation lists,
latest-mode prerequisites, append/verify chain and membership/latest checks, tampered revocation digests,
append validation (missing `--create`, existing `--create`, clock rollback, wrong key, v2
revocation key requirement), tampered fields/hash/signature/prev_hash/sequence, malformed
JSONL/BOM/padding/no-newline, wrong public key, JSON failure reporting, symlink rejection and
incomplete option combinations failing closed.
