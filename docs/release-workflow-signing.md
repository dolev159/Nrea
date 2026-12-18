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
  its `.sha256` sidecar and copies only the verified set into a fresh directory.
- `scripts/release_workflow_sign.py` reads `NREA_RELEASE_METADATA_KEY_PEM` and
  `NREA_RELEASE_METADATA_PUBLIC_KEY_PEM` from the environment, signs the verified asset directory,
  verifies the metadata against the pinned public key and writes it outside the assets directory.
  With no signing key it skips signing and leaves the release explicitly unsigned; a signing key
  without a public verification key fails closed.
- `.github/workflows/release.yml` now builds with `cargo build --release --locked` (including the
  macOS x86_64 cross-build), runs `publish` in the `release-signing` environment, uploads an
  explicit asset allowlist plus `nrea-release-metadata.json` only when signing produced it, and
  no longer uses `--clobber` or `find dist ... cp` wildcard collection.
- `scripts/test_release_workflow.py` (19 tests) covers asset allowlisting/checksum checks, the
  signing helper's skip/fail-closed/sign/verify paths and static workflow policy. CI runs it in
  `schemas-and-secrets` with the other signed-release tests.
- No publisher private key exists in the repository, and no key may ever be committed. Published
  releases must not be described as signed until the owner completes the steps below.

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

- `python scripts/test_release_workflow.py` passes (19 tests, 1 symlink test skipped on Windows).
- `python scripts/test_release_metadata.py` passes (21 tests).
- `python scripts/test_signed_desktop.py` passes (35 tests, 15 skipped on this host).
- Workflow YAML parses and keeps pinned action SHAs, `persist-credentials: false`, least-privilege
  permissions and the green-CI `preflight` gate.

## Bounded collection (development checkout)

The collector applies the metadata verifier's binary size limit before hashing, even when signing
is disabled. Empty binaries are rejected. Each copy stops at the measured length and checks for
an early end or additional data. A length change fails the attempt and triggers cleanup; use a
fresh output directory for retries. The collector still rechecks copied hashes and checksum files.
Keep both directories private and stable: this is not a filesystem snapshot or a lock against
other writers. Run `python scripts/test_release_workflow.py PrepareReleaseAssetsTests` for the
boundary, changing-length and cleanup controls.

## Honest limits

Even after the owner configures keys: signing proves possession of the private key, not that the
build environment was uncompromised; there is no transparency log, network revocation service,
expiry-enforced update feed or freeze protection in the current primitive. The local revocation
list and `--min-tag` are caller-supplied and must be persisted/controlled outside the artifact for
rollback resistance. `verify-release.sh`, `verify-release.ps1` and default installers still do not
consume signed metadata, and there is no OS code signing/notarization or GitHub artifact
attestation/SLSA provenance. No universal protection claim is made.
