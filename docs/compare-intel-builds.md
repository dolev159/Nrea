# Intel rebuild comparison (development only)

Have separate operators build the same [reviewed source](https://github.com/dolev159/Nrea/pull/132)
on independent offline Intel Mac builders. Keep their toolchain inventories, input digests and
logs separate. Transfer the untouched outputs to separate, stable, private directories.

```sh
python3 -I -B scripts/compare_intel_builds.py "${FIRST_WHEEL:?}" "${SECOND_WHEEL:?}"
```

After hashing both wheels, the comparison rechecks each path’s identity, size and
modification time, plus change time on POSIX. This can detect replacement during the
comparison, not prevent later writes. Keep both directories private and stop writers.

Stop on failure. Investigate differences, including archive timestamps, signing and linked
libraries; do not normalize, retag or downgrade to force a match. A match compares filenames
and raw bytes only. It cannot detect a copied file, prove independence, validate the archive
or establish trust. Require an independent reviewer to check provenance, dependencies,
current advisories and the actual wheel, and deliver approval over a separate trusted channel.
Never pipe this result into [lock generation](https://github.com/dolev159/Nrea/pull/130).

## Verify a detached review (development checkout)

Use a dedicated Ed25519 reviewer key, not a builder or release key. Obtain the current
public key and approved full checkout commit independently. Work offline in private,
stable directories. Start with the [candidate lock](intel-wheel-lock.md) for the
separately reviewed wheel. Both request creation and signature verification run the
[wheel payload checks](intel-payload-review.md) on the common digest before using the
lock. Matching builds alone are insufficient: a stale RECORD, unexpected library or
incompatible deployment target stops review. Never install the candidate to perform
these checks. On the review machine:

```sh
python3 -I -B scripts/intel_review.py "${FIRST_WHEEL:?}" "${SECOND_WHEEL:?}" \
  --lock "${LOCK:?}" --commit "${APPROVED_COMMIT:?}" --request "${WORK:?}/request.json"
```

This creates an **unsigned** request. The reviewer must independently reproduce it,
inspect the exact commit, source provenance, both build logs, payload, dependencies,
advisories and lock, and compare the bytes. Only after approval, sign the exact file
(including the final newline) with a trusted offline Ed25519 tool. Transfer the detached
raw signature separately. Never transfer a signing key. On the receiving machine, using
a trusted Python environment with `cryptography` already installed:

```sh
python3 -I -B scripts/intel_review.py "${FIRST_WHEEL:?}" "${SECOND_WHEEL:?}" \
  --lock "${LOCK:?}" --commit "${APPROVED_COMMIT:?}" \
  --signature "${REVIEW_SIGNATURE:?}" --reviewer-key "${TRUSTED_REVIEWER_PEM:?}"
```

Require success and `signature_verified: true` before using either digest. Verification
reconstructs the request; it does not trust a supplied JSON file. It binds the expected
source pin, wheel name and bytes, exact lock and commit, not actual build history or
the current checkout. It does not prove independent operation or check expiry or
revocation. Reconfirm reviewer trust and policy freshness before each use. Stop on doubt.

MEASURED: `python3 scripts/test_intel_review.py` exercises disposable signatures on Linux.
MEASURED: `python3 scripts/test_compare_intel_builds.py` exercises inert files on Linux.
NOT MEASURED: native builds, reproducibility, installation or receipts. AgentRun/OpenAI, not Nexus.
