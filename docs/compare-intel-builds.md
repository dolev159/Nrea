# Intel rebuild comparison (development only)

Have separate operators build the same [reviewed source](https://github.com/dolev159/Nrea/pull/132)
on independent offline Intel Mac builders. Keep their toolchain inventories, input digests and
logs separate. Transfer the untouched outputs to separate, stable, private directories.

```sh
python3 -I -B scripts/compare_intel_builds.py "${FIRST_WHEEL:?}" "${SECOND_WHEEL:?}"
```

Stop on failure. Investigate differences, including archive timestamps, signing and linked
libraries; do not normalize, retag or downgrade to force a match. A match compares filenames
and raw bytes only. It cannot detect a copied file, prove independence, validate the archive
or establish trust. Require an independent reviewer to check provenance, dependencies,
current advisories and the actual wheel, and deliver approval over a separate trusted channel.
Never pipe this result into [lock generation](https://github.com/dolev159/Nrea/pull/130).

MEASURED: `python3 scripts/test_compare_intel_builds.py` exercises inert files on Linux.
NOT MEASURED: native builds, reproducibility, installation or receipts. AgentRun/OpenAI, not Nexus.
