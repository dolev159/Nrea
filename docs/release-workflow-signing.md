# Release workflow signing: owner action and integration status

Date: 2026-12-17 (UTC). Status: **wired into `.github/workflows/release.yml` behind an
owner-key-gated protected environment; no publisher key or environment secrets exist in the
repository, so published releases remain unsigned until the owner configures them.**

## Current state

- `scripts/release_metadata.py` creates and verifies offline Ed25519-signed
  `nrea-release-metadata-v1` JSON (`sign`, `verify`, `keygen`; tests in
  `scripts/test_release_metadata.py`, including local `nrea-revocation-list-v1` revocation checks).
- `scripts/install_signed.py --metadata <file>` verifies that metadata with `--publisher-key`
  before activation; wrong tag, expiry, revocation, tampering and key mismatch fail closed.
- `scripts/prepare_release_assets.py` collects exactly the six allowlisted release assets from
  downloaded artifacts, rejects missing/extra/duplicate/link entries, verifies each binary against
  its `.sha256` sidecar and copies only the verified set into a fresh directory. In this development
  checkout it also applies the [installer](../scripts/install_signed.py) header checks to each
  copied binary. Mislabeled assets fail collection even if their sidecars match.
- `scripts/release_workflow_sign.py` reads `NREA_RELEASE_METADATA_KEY_PEM` and
  `NREA_RELEASE_METADATA_PUBLIC_KEY_PEM` from the environment, signs the verified asset directory,
  verifies the metadata against the pinned public key and writes it outside the assets directory.
  With `--provenance-out`, `--commit` and `--run-id` it also builds and verifies a local
  `nrea-release-provenance-v1` statement binding tag/commit/run id/metadata hash; with no signing
  key it skips both and leaves the release explicitly unsigned; a signing key without a public
  verification key fails closed.
- `.github/workflows/release.yml` now builds with `cargo build --release --locked` (including the
  macOS x86_64 cross-build), runs `publish` in the `release-signing` environment, uploads an
  explicit asset allowlist plus `nrea-release-metadata.json` and `nrea-release-provenance.json`
  only when signing produced them, and no longer uses `--clobber` or `find dist ... cp` wildcard
  collection.
- `scripts/test_release_workflow.py` covers asset allowlisting, header and checksum checks, the
  signing helper's skip/fail-closed/sign/verify/provenance paths and static workflow policy;
  `scripts/test_release_provenance.py` covers the provenance primitive. CI runs the workflow suite in
  `schemas-and-secrets` with the other signed-release tests.
- No publisher private key exists in the repository, and no key may ever be committed. Published
  releases must not be described as signed until the owner completes the steps below.

## Cross-platform packaging replay (development checkout)

**MEASURED** on Linux: `python scripts/test_release_workflow.py` passed 21 tests. The new controls
rejected all six wrong source/destination combinations plus a macOS library in the executable slot;
each had a matching checksum. The committed Mach-O fixture is synthetic. The collector checks
header fields, not complete executable semantics, OS signatures, runtime behavior or ownership.

A separate **MEASURED** replay collected all three cross-linked first-party C programs and their
sidecars with Zig 0.13.0. No executable was run. Reproduce from a trusted checkout with Bash and
GNU `sha256sum` in a temporary directory. Never upload these test programs as CLI releases.

```bash
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export ZIG_GLOBAL_CACHE_DIR="$work/global" ZIG_LOCAL_CACHE_DIR="$work/local"
mkdir "$work/dist"
for target in linux-gnu macos windows-gnu; do
  name=nrea-${target%-gnu}-x86_64
  if [ "$target" = windows-gnu ]; then name=$name.exe; fi
  zig cc -target "x86_64-$target" -Os -s fixtures/native-audit-demo/src/native_audit_demo.c -o "$work/dist/$name"
  (cd "$work/dist" && sha256sum "$name" > "$name.sha256")
done
python3 -I scripts/prepare_release_assets.py --dist "$work/dist" --out-dir "$work/checked"
(cd "$work/checked" && sha256sum -c *.sha256)
```

## Owner steps (one-time, outside the repository)

1. Generate an Ed25519 release metadata keypair **offline** (for example with
   `python scripts/release_metadata.py keygen --out-dir <private-dir>` on a trusted machine).
2. Create a protected GitHub environment named `release-signing` with required reviewers and
   deployment branch/tag restrictions. Store the private key PEM as environment secret
   `NREA_RELEASE_METADATA_KEY_PEM` and the public key PEM as environment secret
   `NREA_RELEASE_METADATA_PUBLIC_KEY_PEM`. Publishing the public key as a repository trust anchor
   is a separate owner decision; verifiers still need it supplied out-of-band.
3. Add tag protection/immutable release policy so only the audited release commit can run the
   publish job.
4. Approve the first signed release explicitly; do not rewrite or force-push tags.

## Verification performed locally

- `python scripts/test_release_workflow.py` passes (20 tests, 1 symlink test skipped on Windows).
- `python scripts/test_release_provenance.py` passes (5 tests).
- `python scripts/test_release_metadata.py` passes (31 tests).
- `python scripts/test_signed_desktop.py` passes (46 tests, 19 skipped on this host).
- Workflow YAML parses and keeps pinned action SHAs, `persist-credentials: false`, least-privilege
  permissions and the green-CI `preflight` gate.

## Honest limits

Even after the owner configures keys: signing proves possession of the private key, not that the
build environment was uncompromised; there is no transparency log, network revocation service,
expiry-enforced update feed or freeze protection in the current primitive. The local revocation
list and `--min-tag` are caller-supplied and must be persisted/controlled outside the artifact for
rollback resistance. `verify-release.sh` and `verify-release.ps1` optionally consume signed metadata when explicitly
passed, but default installers still do not consume signed metadata. A local signed
`nrea-release-provenance-v1` statement is generated with the metadata when the owner key is
configured, but it is not an OIDC/SLSA build-platform attestation; there is no OS code
signing/notarization or external transparency log. No universal protection claim is made.
