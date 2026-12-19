# Match checkout receipts to signed desktop assets

Development checkout only. Use this offline check to answer **are these the exact bytes
reported by our native test jobs?** A rebuild with the same version can produce different
bytes. Do not substitute the hash of a different build to make the check pass.

1. Save the JSON record from each [native checkout job](proposals/native-checkout.md) as
   `linux.json`, `windows.json` and `macos.json` in an otherwise empty directory. Preserve
   the original job logs, runner images, source revision and job URLs separately. Do not
   include installer chatter in the JSON. Do not execute downloaded binaries.
2. Supply the [signed metadata](release-metadata.md) for the exact tag and a separately
   trusted public key. The assets directory must contain only the three desktop binaries
   and their three checksum files. The metadata signature covers their bytes; this check
   does not parse the checksum sidecars or run the installers.
3. From the repository root, with Python and `cryptography` available, run:

```sh
python -I scripts/check_native_receipts.py --tag "$TAG" \
  --metadata "$WORK/nrea-release-metadata.json" --public-key "$TRUST/public.pem" \
  --assets-dir "$WORK/release-assets" --receipts-dir "$WORK/receipts" \
  --require-publisher-control
```

Supply each value-taking option once. Repeating a release path, trust anchor, tag,
commit or run ID is a usage error, even if both values are identical. If a wrapper
already sets an approval, correct it there rather than appending an override.

Strict mode requires every receipt to report the signed test installer and successful
rejection of a different publisher. Older jobs without `wrong_publisher_rejected` cannot
satisfy it. Omit `--require-publisher-control` only for a compatibility review: a missing
control or Intel macOS checksum-only install is then recorded as `null`, never `true`.

Success returns exit zero and `matched: true`. Review the per-host digest, inventory count
and installer mode. Invalid release inputs or a rejected receipt return nonzero. This is a
consistency check, **not runner attestation**: `receipts_authenticated` is always false.
Someone who can replace a receipt can fabricate a matching result. Check provenance and
native execution independently. Use the normal release verifier for revocation and rollback
policy. Synthetic controls in `python scripts/test_release_workflow.py` are not evidence
of an actual Windows or Intel macOS run.

## Require evidence in automation

Development checkout only. Keep these flags **in the trusted command**, not in the
optional argument group that supplies the files. Otherwise a wrapper that drops an
entire group can silently request a less strict review.

| Fixed flag | Inputs that must still be supplied and verified |
| --- | --- |
| `--require-signed-revocations` | Signed list and one trusted revocation key or keyring, in either mode |
| `--require-release-build` | Signed desktop pair, provenance, approved release commit and release run ID |
| `--require-receipt-pins` | Signed desktop pair and both retained JSON digests from intake |

For a strict pair review, use the [pinned build command](#pin-the-release-build),
add the [revocation inputs](#signed-revocations-during-matching) and
[receipt digests](#pin-the-staged-receipt-bytes), and keep all three flags above.
A missing group must fail even when the other groups verify. Stop on nonzero exit;
check the returned build, digests and revocation status against the approved policy.
These flags do not authenticate the runner. Without them, complete groups remain
optional, and incomplete or invalid groups still fail.

## Signed revocations during matching

Development checkout: add these options to the full review or either desktop pair command:

```sh
--revocation-list "$WORK/revocations.json" --revocation-public-key "$TRUST/revocations.pem"
```

Alternatively replace the revocation public key with `--revocation-keyring "$TRUST/revocations.json"`.
Use an independently trusted authority and a current signed list. Require success, `matched: true`
and `signed_revocations_checked: true`. The check applies to the **metadata signer and release tag**
within the same verification that checks the assets. It does not revoke a separate detached key,
authenticate receipts, guarantee the newest list or maintain a rollback floor. Omitting these
options leaves `signed_revocations_checked` false. Never retry without a required policy.

## Windows and Intel Mac handoff

Development only, stacked on the [receipt checker](https://github.com/dolev159/Nrea/pull/93).
Use `--signed-desktop-pair` when the review is limited to Windows x64 and Intel macOS.
It requires the detached release signature **in addition to** signed metadata. The normal
three-host command above still requires Linux. A pair result cannot satisfy that gate.

1. Use the [publisher-control runner](https://github.com/dolev159/Nrea/pull/82) on trusted
   native build hosts, not a cross-build runner. Review the pinned dependencies for each
   host first. Do not disable the Intel dependency checks if wheels are missing. Use an
   empty private directory and preserve each job's logs and source revision separately.
2. Capture stdout from the trusted checkout build **before** publishing those exact files.
   On Windows use `cmd.exe` for byte-preserving redirection. On Intel macOS use a shell.
   Run only the command for the current host. Stop on any nonzero status and discard its
   output; never create or edit a receipt by hand. No signed runner available means NOT MEASURED.

```text
python scripts/native_checkout.py windows target/release --require-publisher > windows.json
python3 scripts/native_checkout.py macos target/release --require-publisher > macos.json
```

3. Transfer just those two original JSON files to `pair/` in the review workspace. Use
   independently provisioned trust anchors and minimum tag. Verify revocation and freshness
   separately. From a trusted checkout, on stable local directories, run:

```sh
python3 -I scripts/check_native_receipts.py --signed-desktop-pair \
  --tag "${TAG:?}" --minimum-tag "${MINIMUM:?}" \
  --assets-dir "${WORK:?}/release-assets" --receipts-dir "$WORK/pair" \
  --metadata "$WORK/nrea-release-metadata.json" --public-key "${TRUST:?}/metadata.pem" \
  --signature "$WORK/release.sig" --publisher-key "$TRUST/publisher.pem"
```

The command checks the complete signed release set, including Linux, parses every checksum,
requires both test installers to have rejected the wrong publisher, and emits one JSON result.
The pair checker compares the raw bytes it parses for each checksum with the signed
metadata digest before checking the binary hash. Even a line-ending change after the
signed asset scan invalidates the match. Keep the directory stable throughout review;
this is not a lock on subsequent changes.
Require zero exit, `matched: true`, `detached_signature_verified: true` and both host entries.
The publisher signature authenticates release bytes, **not** test jobs. `receipts_authenticated`
remains false. Test signing does not establish a production installation, Authenticode or
notarization. Do not substitute a new build, infer a missing Linux result or downgrade to
checksum mode. A later binary signing step that changes bytes requires fresh native evidence.

### Pin the release build

On a checkout with [direct receipt capture](https://github.com/dolev159/Nrea/pull/97),
use `--receipt-dir receipts` instead of stdout redirection on each native host. Keep
`windows.json` and `macos.json` unmodified. Check the original runner logs, architecture,
checkout revision and job identity separately. Transfer only these files into `pair/`.

If signed [release provenance](release-provenance.md) exists, require the approved
commit **and** release workflow run. Obtain both independently from the reviewed release
record, not by copying the values out of the file being verified. This is the release
run ID, not either native job ID. On the review host use:

```sh
python3 -I scripts/check_native_receipts.py --signed-desktop-pair \
  --tag "${TAG:?}" --minimum-tag "${MINIMUM:?}" \
  --assets-dir "${WORK:?}/release-assets" --receipts-dir "$WORK/pair" \
  --metadata "$WORK/nrea-release-metadata.json" --public-key "${TRUST:?}/metadata.pem" \
  --signature "$WORK/release.sig" --publisher-key "$TRUST/publisher.pem" \
  --provenance "$WORK/nrea-release-provenance.json" \
  --require-commit "${APPROVED_COMMIT:?}" --require-run-id "${APPROVED_RUN_ID:?}"
```

Require all the pair checks above and a non-null `verified_release_build` containing the
approved `commit`, `run_id` and the raw `metadata_sha256`. Even a whitespace-only change
to metadata invalidates this binding. Without the build options this field is `null`.
Do not remove a required pin to retry a failure. This checks a publisher statement, **not**
a build-platform attestation or a signature on receipts. No native run is inferred.

### Pin the staged receipt bytes

For a pair staged by [offline intake](receipt-intake.md), retain the successful intake
result separately from the pair directory. Append both options to either signed pair
command above, using the lowercase `receipt_sha256.windows` and `receipt_sha256.macos`
values from that retained result, in that order:

```sh
--windows-receipt-sha256 "${WINDOWS_RECEIPT_SHA256:?}" --macos-receipt-sha256 "${MACOS_RECEIPT_SHA256:?}"
```

These are JSON byte hashes, **not** ZIP upload or binary hashes. Do not recompute them
from the files under review. Require `verified_receipt_sha256` to match the retained
pair; it is `null` without pins. Even newline changes invalidate the comparison.
This checks continuity from intake, not the identity of the runner. Keep the signed
release build checks and independent log review.
