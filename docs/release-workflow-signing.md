# Release workflow signing: owner action and integration plan

Date: 2026-12-17 (UTC). Status: **not wired into `.github/workflows/release.yml`; owner key and
protected environment required.** This document records the exact remaining step so the signed
release metadata primitive and the optional installer gate can be connected without committing any
secret.

## Current state

- `scripts/release_metadata.py` creates and verifies offline Ed25519-signed
  `nrea-release-metadata-v1` JSON (`sign`, `verify`, `keygen`; tests in
  `scripts/test_release_metadata.py`).
- `scripts/install_signed.py --metadata <file>` verifies that metadata with `--publisher-key`
  before activation; wrong tag, expiry, tampering and key mismatch fail closed.
- `.github/workflows/release.yml` still builds and uploads binaries plus same-workflow `.sha256`
  files only. It does not publish signed release metadata, has no protected release environment
  approval, and uses `gh release upload --clobber`.
- No publisher private key exists in the repository, and no key may ever be committed. Published
  releases must not be described as signed until the owner completes this action.

## Owner steps (one-time, outside the repository)

1. Generate an Ed25519 release metadata keypair **offline** (for example with
   `python scripts/release_metadata.py keygen --out-dir <private-dir>` on a trusted machine).
2. Store the private key as a GitHub Actions secret in a protected environment (for example
   `release-signing` with required reviewers) named `NREA_RELEASE_METADATA_KEY_PEM`; keep the
   public key in the repository only if it is intended as a trust anchor (public keys are not
   secrets, but publishing one is an owner decision).
3. Add tag/environment protection so only the audited release commit can run the publish job.
4. Approve the first signed release explicitly; do not rewrite or force-push tags.

## Workflow integration sketch (not yet applied)

The signing step must run in the publish job **after** downloading/building the exact release
assets, produce `nrea-release-metadata.json`, verify it locally with the public key, and upload it
with the assets. Sketch only — review and test in a non-publishing workflow run before enabling:

```yaml
# In the protected publish job, after release assets are present in ./dist:
- name: Sign release metadata (optional; requires protected environment secret)
  env:
    NREA_RELEASE_METADATA_KEY_PEM: ${{ secrets.NREA_RELEASE_METADATA_KEY_PEM }}
  run: |
    set -euo pipefail
    if [ -z "${NREA_RELEASE_METADATA_KEY_PEM:-}" ]; then
      echo "No release metadata signing key configured; skipping signed metadata (release remains unsigned)."
      exit 0
    fi
    # Write the key only to a private temporary file, never to the repository or logs.
    umask 077
    key_file="$(mktemp)"
    trap 'rm -f "$key_file"' EXIT
    printf '%s' "$NREA_RELEASE_METADATA_KEY_PEM" > "$key_file"
    python scripts/release_metadata.py sign \
      --assets-dir ./dist --tag "$TAG" --key "$key_file" \
      --issued-utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
      --out ./nrea-release-metadata.json
    # Verify against the public key before upload; pin the public key outside the artifact.
    python scripts/release_metadata.py verify \
      --metadata ./nrea-release-metadata.json --assets-dir ./dist \
      --public-key ./release-metadata-public.pem --min-tag "$MINIMUM_TAG" --json
```

Before enabling: remove `--clobber` from the upload command, upload an explicit allowlisted asset
set including `nrea-release-metadata.json`, add `cargo build --locked` to the release build, and
add a release-workflow check that the tag commit matches the audited commit. These changes require
owner review because they affect official release publication.

## Honest limits

Even after wiring: signing proves possession of the private key, not that the build environment was
uncompromised; there is no transparency log, revocation list, expiry-enforced update feed or
freeze protection in the current primitive. `--min-tag` and clock checks are caller-supplied and
must be persisted/controlled outside the artifact for rollback resistance. No universal protection
claim is made.
