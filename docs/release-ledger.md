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
  supplied) verifies it with `--revocations-public-key` for signed v2 lists. For manual signer
  rotation, `--previous-public-key` or `--previous-keyring` supplies the trusted previous signer
  key(s) when the new `--key` differs; the new entry records the new `signer_key_id`. Writes
  atomically (temp file + fsync + replace) and preserves all previous bytes.
- `verify` checks the full chain and signatures against either `--public-key` or a local
  `nrea-release-keyring-v1` `--keyring` (not both), then optionally proves the supplied metadata
  file (and revocation list digest) is recorded; `--require-latest` additionally requires that
  matching entry to be the ledger head. The report includes the head `ledger_signer_key_id` and
  sorted `ledger_signer_key_ids` used across entries. `--json` emits
  `nrea-transparency-ledger-report-v1` or `{"valid": false, "error": ...}`. Incomplete option
  combinations fail closed: `--require-latest` without `--metadata`,
  `--revocations-public-key` without `--revocations`, both/neither trust anchors and previous
  trust options without an existing ledger are rejected.
- Exit codes: `0` success, `1` any validation/signature/IO failure, `2` CLI usage.

## Integration with installer and release verifiers

The signed offline installer and both release verifiers can optionally require that the verified
metadata artifact is recorded in a local ledger before activation or smoke:

- `install_signed.py --metadata-ledger <file> --metadata-ledger-public-key <PEM>` (or
  `--metadata-ledger-keyring <nrea-release-keyring-v1.json>`, not both), optional
  `--metadata-ledger-require-latest`;
- `verify-release.sh --metadata-ledger <file> --metadata-ledger-public-key <PEM>` (or
  `--metadata-ledger-keyring <file>`), optional `--metadata-ledger-require-latest`;
- `verify-release.ps1 -MetadataLedger <file> -MetadataLedgerPublicKey <PEM>` (or
  `-MetadataLedgerKeyring <file>`), optional `-MetadataLedgerRequireLatest`.

Incomplete ledger option combinations fail closed before activation/network; a ledger that does
not contain the exact metadata artifact or whose signer is not trusted fails closed.

## Honest limits

This ledger proves local consistency and that an artifact was recorded under a trusted ledger
key; it does not prevent a compromised operator from deleting the whole file, maintaining a
forked ledger, rolling back the file together with the clock, or withholding newer entries.
There is no gossip, witness cosigning, public append-only service, timestamp authority,
revocation publication, network key distribution or automatic rotation, or transparency-log
inclusion proof. Local metadata/ledger keyrings and `--previous-*` allow manual signer rotation
overlap, but the operator must distribute the new key and retire/revoke the old key out of band. Revocation lists are
bound by SHA-256 digest; ledger entries record release metadata and optional revocation digests,
not standalone revocation events.

## Tests

```bash
python scripts/test_release_ledger.py
```

Seven tests cover append/verify chain and membership/latest checks, tampered revocation digests,
append validation (missing `--create`, existing `--create`, clock rollback, wrong key, v2
revocation key requirement), tampered fields/hash/signature/prev_hash/sequence, malformed
JSONL/BOM/padding/no-newline, wrong public key, JSON failure reporting, symlink rejection,
keyring verification, signer rotation with previous trust, and incomplete option combinations
failing closed.

## Rejection memory control

The development verifier counts record delimiters before parsing and looks for each newline
within the byte limit. It no longer decodes and splits the full ledger to reject too many
entries. This does not remove the input buffer or the verified entries returned to callers.

**MEASURED** on Linux, CPython 3.12.16, one invocation per malformed 1 MiB input, same
interpreter environment. Peak additional bytes traced by `tracemalloc` during rejection:

| Input | Base `53539cd` | Bounded reader |
|---|---:|---:|
| Newlines only, entry count rejected | 10,562,161 | 748 |
| Single oversized line, byte limit rejected | 3,146,902 | 613 |

Input construction and imports precede tracing. These are not process RSS, throughput or
valid-ledger measurements; exact allocations can vary. No signature verification is reached.
Reproduce separately in each checkout with the signed-test Python environment active:

```bash
PYTHONPATH=scripts python - <<'PY'
import tracemalloc, release_ledger as ledger
from cryptography.exceptions import InvalidSignature
for raw in (b'\n' * 1048576, b'x' * 1048575 + b'\n'):
    tracemalloc.start()
    try:
        ledger.verify_ledger_bytes(raw, {'unused': None})
    except ValueError as error:
        print(str(error), tracemalloc.get_traced_memory()[1])
    else:
        raise AssertionError('malformed input accepted')
    finally:
        tracemalloc.stop()
PY
```
