# Intel Mac: prepare a candidate dependency lock

Supply each approval and output option once, including in wrapper scripts. Source staging,
payload review, lock creation and checking, detached review and desktop wheel staging reject
repeated options even when the values match. If a wrapper already supplied a digest or a
reviewer key, correct the original invocation instead of appending an override.


Development checkout only. **Do not dispatch receipt collection yet.** The desktop lock is
for Windows x64 and Apple Silicon. The [pinned cryptography release](https://pypi.org/pypi/cryptography/51.0.1/json)
has no Intel Mac wheel. Do not downgrade to the [older universal build](https://pypi.org/pypi/cryptography/48.0.1/json)
with published advisories. Do not retag an ARM binary or let pip build during installation.

For an offline, reviewed CPython 3.13 Intel environment:

1. Obtain an independently reviewed, thin x86_64 ABI3 wheel built for Intel macOS from the
   [pinned cryptography source](https://github.com/dolev159/Nrea/pull/132). Verify its provenance, build toolchain, deployment target and
   linked libraries separately. Retain the approved **wheel** SHA-256 outside the wheelhouse.
   The source archive hash is not the wheel hash. Stop if no reviewed build exists.
2. In a private, stable directory place that wheel alongside the Intel [cffi](https://pypi.org/pypi/cffi/2.1.1/json)
   and portable [pycparser](https://pypi.org/pypi/pycparser/3.12/json) wheels. Use a fresh output path.

```sh
python3 -I scripts/intel_wheel_lock.py "${REVIEWED_WHEEL:?}" \
  --approved-sha256 "${APPROVED_WHEEL_SHA256:?}" --out "${WORK:?}/candidate.txt"
```

This binds the candidate to the approved bytes, checks the expected filename and extension
header, and retains desktop versions. It rejects ambiguous member paths, inconsistent
package and wheel metadata, a truncated header or out-of-bounds command region, and reads
the bounded extension through its ZIP checksum. It does not validate each load command,
linked libraries, deployment target, RECORD or every archive payload. A matching header does not prove loadability or trust.
Review the entire lock independently; do not use the reported hash as its own approval.
Apply the [lock policy](https://github.com/dolev159/Nrea/pull/114) before use. On native Intel
macOS in a fresh CPython 3.13 environment, point `LOCK` at the approved snapshot:

```sh
python3 -I -m pip --isolated install --dry-run --ignore-installed --no-index --no-cache-dir \
  --find-links "${WHEELS:?}" --only-binary=:all: --require-hashes -r "${LOCK:?}"
```

Stop on any failure. After review, repeat without `--dry-run`, run `python3 -I -m pip check`, then
[preflight](https://github.com/dolev159/Nrea/pull/125). A private wheel is not available to a
hosted job by default. Do not commit wheels or treat a lock as a native receipt.

**MEASURED** on Linux: `python3 scripts/test_intel_wheel_lock.py` uses inert ZIP fixtures.
`pip download --only-binary=:all: --no-deps --implementation cp --python-version 313 --platform macosx_15_0_x86_64 cffi==2.1.1 pycparser==3.12` and `sha256sum *.whl` matched the candidate pins in a clean directory;
the same selector with `cryptography==51.0.1` found no match. **NOT MEASURED:** native build,
installation, execution or receipt collection. AgentRun / OpenAI assistance, not Nexus evidence.

## Stage the independently approved inputs (development only)

After [rebuild comparison](compare-intel-builds.md) and independent review of the actual
wheel **and** the exact candidate lock, keep both digests separately from the inputs.
Place the Intel cffi and portable pycparser wheels beside the first untouched rebuild.
Use trusted, stable private directories and a fresh output outside the checkout.

```sh
python3 -I -B scripts/stage_intel_wheels.py "${FIRST_WHEEL:?}" "${SECOND_WHEEL:?}" \
  --approved-wheel-sha256 "${APPROVED_WHEEL_SHA256:?}" --lock "${LOCK:?}" \
  --approved-lock-sha256 "${APPROVED_LOCK_SHA256:?}" --out "${WHEELS:?}"
```

This checks both rebuilds, replays candidate generation and requires byte equality with
the separately pinned lock. Extra hashes or changed line endings require fresh review.
Only the verified wheel files are copied, never HTML indexes. On a failed write the
helper attempts to remove unchanged files it just staged, not unrelated entries or a
replacement directory. Cleanup is best effort, not atomic. Inspect any leftovers in
private and retry with a fresh path; never install from a failed staging attempt. The tool cannot establish builder independence or grant approval. Keep pip
hash checks enabled and supply the same lock and lock digest to [offline capture](offline-desktop-capture.md).

MEASURED: `python3 scripts/test_stage_intel_wheels.py` uses inert fixtures on Linux.
NOT MEASURED: genuine Intel rebuild, approval, installation or receipt. AgentRun/OpenAI, not Nexus.
