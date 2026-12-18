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
python scripts/check_native_receipts.py --tag "$TAG" \
  --metadata "$WORK/nrea-release-metadata.json" --public-key "$TRUST/public.pem" \
  --assets-dir "$WORK/release-assets" --receipts-dir "$WORK/receipts" \
  --require-publisher-control
```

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
