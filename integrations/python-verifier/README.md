# NREA Python manifest verifier

`verify_manifest.py` is an application-side verifier for Python 3.12+ that
verifies a prepared artifact directory containing `nrea-manifest.json` and,
when present, `nrea-manifest.sig.json`.

## Dependency

Ed25519 verification uses the `cryptography` package:

```sh
python -m pip install cryptography
```

(`requirements.txt` lists `cryptography>=41.0`.) If a signature must be checked
and `cryptography` is not installed, the verifier raises
`VerifierDependencyError` and the CLI exits with code `2` and a clear message;
it never silently skips signature verification. Unsigned integrity-only checks
do not need `cryptography`.

## What it verifies

- `nrea-manifest.json` is present, parseable, and uses `schema_version` `"1.0"`
  and `algorithm` `"sha256"`, with `file_count`, `total_bytes` and a `files`
  array of `{ path, size, sha256 }` records.
- Manifest paths are relative, forward-slash, and safe: absolute paths, drive
  letters/colons, backslashes, control characters, `.` / `..` segments, trailing
  dots/spaces and Windows reserved names are rejected as `manifest_invalid`.
  Duplicate entries are rejected.
- Every listed file exists, matches its recorded size and SHA-256, and no
  unexpected files are present. Root-level `nrea-*` metadata files are ignored
  and a root `.git` directory is skipped. Symlinks/reparse points are never
  followed; the walk is bounded (depth 32, 20,000 files, 4 GiB total).
- When `nrea-manifest.sig.json` is present: `algorithm` is `ed25519`, all hex
  fields have the right length, `manifest_sha256` matches the SHA-256 of the
  **canonical manifest bytes**, and the Ed25519 signature over those bytes
  verifies with the embedded public key (and matches the trusted key when one
  is supplied).

### Canonical manifest bytes

Verified against `crates/nrea-integrity/src/manifest.rs`
(`canonical_manifest_bytes` / `sign_manifest` / `verify_manifest_bytes`): NREA
signs the `serde_json::to_string_pretty` serialization of the manifest struct,
with `files` sorted by path (UTF-8 byte order), `file_count` and `total_bytes`
recomputed, fixed field order (`schema_version`, `algorithm`, `file_count`,
`total_bytes`, `files`; each record `path`, `size`, `sha256`), two-space
indentation and a trailing newline. The manifest file written by `nrea protect`
is exactly those bytes, so for untouched manifests canonical bytes equal raw
file bytes. If the manifest is merely reformatted (whitespace/key order), this
verifier still verifies the signature over the canonical bytes, matching
`nrea verify`. The JavaScript, .NET, Java and Python verifiers all verify canonical manifest bytes consistently
and reject mismatched `file_count`/`total_bytes` as `manifest_invalid`.

## CLI usage

```sh
python integrations/python-verifier/verify_manifest.py <artifact-dir> \
  [--manifest <path>] [--signature <path>] \
  [--public-key <hex-or-json-file>] [--public-key-hex <hex>] \
  [--require-signature] [--json]
```

| Option | Description |
|---|---|
| `--manifest <path>` | Manifest file (default: `<artifact-dir>/nrea-manifest.json`) |
| `--signature <path>` | Detached signature envelope (default: `<artifact-dir>/nrea-manifest.sig.json`) |
| `--public-key <spec>` | Trusted Ed25519 public key: 64-char hex, or path to a hex or JSON (`public_key`) key file |
| `--public-key-hex <hex>` | Trusted Ed25519 public key as 64-char hex |
| `--require-signature` | Require a valid signature and a trusted public key (development checkout) |
| `--json` | Print the verification report as JSON |
| `-h`, `--help` | Show help |

Exit codes: `0` verified, `1` verification failed, `2` usage/IO error or
missing `cryptography` dependency. Without `--public-key`/`--public-key-hex`,
a valid signature is reported as `signature_ok: true` but
`signature_trusted: null` (integrity, not authenticity). Pass
`--require-signature` together with a pinned trusted key for authenticity.

## Manifest input policy

The development verifier rejects a decoded `files` array longer than 20,000 entries
before validating individual records. Invalid record diagnostics stop at the issue
budget of 10,000. Paths must be representable in UTF-8; a digest cannot end with a
newline. Duplicate JSON field names and unsupported header values are not echoed into
errors. Diagnostics can still contain artifact paths; review before sharing.
Run `python integrations/python-verifier/test_manifest_limits.py` without the Rust CLI.

## Programmatic use

Save this as `check_release.py` beside `verify_manifest.py`. Run
`python check_release.py ./staged ./public.json` with a public key you obtained
independently of the artifact. This example requires publisher authentication,
not just a signature from the key embedded in the release.

```python
import sys
from verify_manifest import verify_artifact

if len(sys.argv) != 3 or not sys.argv[2].strip():
    print("usage: check_release.py ARTIFACT PUBLIC_KEY", file=sys.stderr)
    raise SystemExit(2)

report = verify_artifact(sys.argv[1], public_key=sys.argv[2], require_signature=True)
if not report["ok"] or report["signature_trusted"] is not True:
    for issue in report["issues"]:
        print(issue["kind"], issue["path"], issue["detail"], file=sys.stderr)
    raise SystemExit(1)
```

Report fields mirror `nrea verify` / the JavaScript verifier: `ok`,
`manifest_present`, `manifest_ok`, `signature_present`, `signature_ok`,
`signature_trusted`, `files_expected`, `files_verified`, `files_missing`,
`files_modified`, `files_unexpected`, `issues` (`kind`, `path`, `detail`) and
`notes`.

## Inventory completeness

The development verifier counts every directory entry it enumerates, including directories
and ignored metadata, before sorting. The entire walk allows 100,000 entries in addition
to the existing policy of at most 20,000 payload files. Both limits must hold. Unreadable
directories, failed entry inspection, filenames not representable as UTF-8 and regular files
resolving outside the tree produce `verification_incomplete` and `ok: false`. Restore read
access or stage a smaller, stable UTF-8 tree and regenerate the manifest before retrying.

Run `python integrations/python-verifier/test_inventory.py` from the project root to
exercise these paths without the Rust CLI. The existing exclusions still apply; an
inventory result does not certify the contents of ignored directories or symlinks.

## Tests

```sh
python -m unittest -v integrations/python-verifier/test_verify_manifest.py
```

Install `integrations/python-verifier/requirements.txt` first. With no built
CLI, the tests sign a small fixture in memory using `cryptography`, `hashlib`
and the standard JSON encoder, independently of the verifier's serializer.
Only the two Rust interoperability checks need a binary. They are reported as
skips, not passes. This mode checks the Python SDK, not the Rust producer.

For the full suite, build `target/release/nrea` (`nrea.exe` on Windows) or set
`NREA_BIN` to the executable. The suite then uses the real CLI to generate
keys, stage and sign the fixture, and cross-check verification. An explicit
`NREA_BIN` that does not name a file is an error, not a fallback.

They cover: valid signed
artifact (including non-ASCII paths), canonical manifest bytes equal the
written manifest, untrusted key note, modified/missing/unexpected files,
ignored root `nrea-*` metadata, wrong key, tampered signature, reformatted
manifest still verifying over canonical bytes (cross-checked with
`nrea verify`), mismatched counts/totals rejected, altered manifest, unsigned artifact, traversal/unsafe paths,
malformed manifest/signature, unsupported algorithm, invalid trusted key,
detached overrides, missing `cryptography` dependency error (API and CLI), and
CLI exit codes `0`/`1`/`2`.

## Input stability

Run `python integrations/python-verifier/test_input_identity.py` from the repository root.
These standalone tests need neither a Rust build nor a signing key. The development verifier
checks the identity, size and timestamps of each opened regular file before and after reading,
then rechecks its path. It requests nonblocking and no-follow opens where available. A file
that cannot be hashed fails verification even if it was not listed in the manifest.

Use a private, quiescent directory and pin the expected key independently. These checks do
not freeze parent directories, detect every in-place edit or prevent changes after verification.
On failure, discard the result and verify a fresh, trusted snapshot before use.

## Trust model and limitations

- Anyone can generate a new NREA keypair and re-sign a forged artifact. The
  signature only proves consistency with the embedded key; **authenticity
  requires pinning the expected public key** (`--public-key` /
  `--public-key-hex` or the programmatic argument) and `--require-signature`.
- Application-side checks run inside the app and can be bypassed by patching
  the client; use NREA as tamper evidence, not as a substitute for server-side
  authority or secrets.
- The verifier reads the whole manifest/signature bounded in memory (16 MiB /
  1 MiB) and streams file hashes; it rejects symlink file inputs and skips symlinks during traversal.
