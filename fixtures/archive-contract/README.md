# Archive inventory compatibility check

[The reference manifest](nrea-manifest.json) describes a temporary release containing only the listed
files, with paths relative to `fixtures/`. It does **not** describe this directory or sign the checkout.
The tests reuse existing first-party bytes rather than storing more archives. Limits: six fixed paths,
8 KiB each, 32 KiB overall. No extraction, app execution, external download or persisted signing key.

From the repository root with Node, Python, `cryptography`, `jsonschema` and the workspace Rust toolchain:

```sh
python scripts/validate-schemas.py fixtures/archive-contract/nrea-manifest.json
python scripts/test_archive_contract.py -v
cargo test -p nrea-cli --test archive_contract
```

### Publisher rollover (development)

Run `python scripts/test_archive_contract.py ArchiveContract.test_publisher_rollover -v` and
`cargo test -p nrea-integrity --test publisher_rollover`. Keep the inventory unchanged while
switching the signature, embedded public key and independently selected publisher pin. Only
matching combinations may pass. The Python replay requires every archive to remain verified
even when publisher authentication fails. Rust also exchanges each pair of archive paths:
unchanged file count and aggregate size must not preserve either publisher's signature.
These tests use disposable signers. They do not distribute keys, revoke a key or enforce freshness.

### Original baseline

MEASURED on Linux with Python 3.12.16, cryptography 51.0.1 and Node 24.22.3: the schema check and
all three Python tests passed. The six files total 30,038 bytes. The Python test signs the original
canonical inventory once with a disposable in-memory Ed25519 key. It checks both SDK CLIs with a
separate public pin, not just their exit codes:

| Packaging case | Node and Python expected and observed |
|---|---|
| Original | Trusted signature; all six files verified |
| Compact JSON, reversed file list | Same trusted signature; all six verified |
| APK and IPA contents swapped in the temporary copy | Signature still trusted; four verified, both changed paths identified; exit 1 |

The last case preserves file count and aggregate bytes. A valid signature over the manifest alone
is not a successful release check. Require `ok` **and** a trusted signature.

The Python replay also checks ZIP member counts, sizes and CRCs (APK, IPA, JAR), the ASAR verifier's
file and block totals and the Unreal adapter's PAK index. The Rust test independently compares canonical
bytes, file hashes, JAR class counts and Godot PCK inspection counts. This is fixed compatibility
coverage, not a crash search, a claim about all possible archives, or execution evidence from an
engine, device or app store. Review intended fixture changes and their producers before updating any
reference hash. Never use this test manifest as a publisher trust anchor.

## Mobile packaging replay

Run `python3 scripts/test_mobile_archive_contract.py -v` with Python 3.10+ and Node on PATH.
The test checks the original APK and IPA against the reference digests, then rewrites each
in reverse member order using stored and deflated entries, with and without streaming data
descriptors. It checks the member bytes before comparing scanner results. No extraction,
installation, mobile signing tool or device is involved.

MEASURED with that command on Linux: all four rewrites per fixture changed the outer digest.
The Android adapter still scanned all 14 entries and reported 19 findings; the iOS adapter
scanned all 12 and reported 18. The comparison preserves repeated findings by rule, path,
severity and category, not presentation order or generated IDs. An unchanged scan does not
make the original release inventory valid for the repackaged file.
