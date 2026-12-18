# Review the Intel wheel payload (development only)

After [independent rebuild comparison](https://github.com/dolev159/Nrea/pull/141), run on
both untouched wheels in a stable private directory. Use the expected wheel digest retained
by the other builder, not the source archive digest. This is a cross-check, **not approval**.

```sh
python3 -I -B scripts/review_intel_payload.py "${WHEEL:?}" --expected-sha256 "${EXPECTED_WHEEL_SHA256:?}"
```

Stop on nonzero exit. The checker reads one bounded snapshot, checks the outer digest before
parsing ZIP, verifies the [RECORD inventory](../integrations/python/verify_wheel.py) and checks
that the sole `.so` or `.dylib` is the expected thin Intel extension. Its declared minimum
macOS version must not exceed the filename's compatibility claim. The strict subset rejects
extra libraries, directory entries and extensions over 16 MiB; failures require investigation,
not retagging or downgrading. It checks load command boundaries and deployment declarations,
not every command's semantics, dependency resolution, metadata authenticity or loadability.

Require independent provenance, toolchain, linked-library and advisory review. Only a separate
reviewer can authorize the digest for the [candidate lock](https://github.com/dolev159/Nrea/pull/130),
which additionally checks package metadata. Do not pipe the output into lock generation.

MEASURED: `python3 scripts/test_review_intel_payload.py` on Linux with inert fixtures.
NOT MEASURED: native build, installation or receipts. AgentRun/OpenAI assistance, not Nexus.
