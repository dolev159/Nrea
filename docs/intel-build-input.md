# Stage the Intel Mac build input (development only)

The desktop lock is for installation. Do not insert a source hash into that lock or
permit a source build during receipt collection. Instead, obtain the source distribution
from the [pinned PyPI release](https://pypi.org/pypi/cryptography/51.0.1/json) separately.
Check its provenance and current advisories independently before proceeding. Do not run
package metadata or build hooks to obtain an unreviewed archive.

```sh
python3 -I -B scripts/intel_build_input.py "${ARCHIVE:?}" --out-dir "${PRIVATE:?}"
```

Source staging, candidate lock generation and Intel lock review all require a complete
[desktop baseline](../scripts/signed-desktop-requirements.txt) with exact versions,
SHA-256 pins and the Windows marker. A matching cryptography version alone is not
enough. If the baseline changes, review the whole file before continuing.

Use an existing, trusted private directory outside the checkout. This command checks the
desktop version, size and SHA-256, then writes the checked bytes once under their canonical
name. It does not unpack, install, download, attest or execute anything from the archive.

MEASURED on Linux: the command staged `cryptography-51.0.1.tar.gz` (909613 bytes), and
`cmp "$ARCHIVE" "$PRIVATE/cryptography-51.0.1.tar.gz"` confirmed byte equality. Reproduce
the refusal checks with `python3 scripts/test_intel_build_input.py`.

For an independently reviewed native Intel build, provision a disposable offline builder
with the build dependencies specified in the verified `pyproject.toml`, the Rust toolchain
required by `Cargo.toml`, the locked Cargo dependencies and reviewed OpenSSL libraries.
Keep the builder separate from the installer environment. After review, in a disconnected
builder with an empty wheel output directory:

```sh
CARGO_NET_OFFLINE=true python3 -I -m pip --isolated --disable-pip-version-check wheel \
  --no-index --no-build-isolation --no-cache-dir --no-deps --wheel-dir "${OUTPUT:?}" \
  "${PRIVATE:?}/cryptography-51.0.1.tar.gz"
```

NOT MEASURED: this native build, wheel compatibility and execution. Building executes
third-party code. Retain toolchain and dependency provenance, build logs and the output
hash privately. Require independent wheel review before the [candidate lock step](https://github.com/dolev159/Nrea/pull/130).
Never reuse the source digest as wheel approval. AgentRun/OpenAI assistance, not Nexus.
