# Canonical inventory bytes

Run `cargo test -p nrea-integrity --test reproducibility` from the checkout root.
The test builds temporary releases in opposite creation orders, with and without
hashes computed during traversal. Empty directories and root action metadata do
not enter the inventory. A nested `nrea-banner.txt` does. The binary contains
every byte in ascending order; the text files distinguish CRLF from LF, and
`scene 10` sorts before `scene 2`. Rebuilding after writing the manifest must
not add the manifest itself. Signatures are compared with the same ephemeral key.

Run `python3 scripts/test_manifest_bytes.py` with Node on PATH for an independent
check of the Python and JavaScript serializers. Both must reproduce these exact
UTF-8 bytes, including the final LF, even with reversed records. The snapshots
are a compatibility contract, not generated output to refresh on test failure.
