# Release workflow signing: owner action and integration status

Date: 2026-12-18 (UTC). Status: **wired into `.github/workflows/release.yml` behind an
owner-key-gated protected environment, and mandatory for stable tags: a `vMAJOR.MINOR.PATCH` tag
without signing material now fails the publish job instead of releasing unsigned. Pre-release tags
(for example `v1.1.0-rc.1`) may still publish unsigned, marked as a GitHub pre-release with an
"UNSIGNED DEVELOPMENT BUILD" note. No publisher key or environment secrets exist in the
repository; v1.0.0 and earlier were published unsigned.**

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
  Use a stable, private parent with no concurrent writers. Collection checks the output set
  again before handoff. On failure it tries to remove only exclusively created files whose
  identities and sizes still match, never sweeping the directory. Check any leftovers manually
  and retry with a fresh path. These checks do not lock the filesystem or prevent a racing swap.
  Development collection permits at most 64 files and directories combined below `--dist`,
  including empty directories, and at most 8 directory levels below that root. Exceeding either
  limit stops the entire collection before hashing or output. Use a fresh, private artifact tree:
  queued directories are rechecked before descent, but the tree is not locked.
- `scripts/release_workflow_sign.py` reads `NREA_RELEASE_METADATA_KEY_PEM` and
  `NREA_RELEASE_METADATA_PUBLIC_KEY_PEM` from the environment, signs the verified asset directory,
  verifies the metadata against the pinned public key and writes it outside the assets directory.
  In the development helper, the signing key is parsed in memory. The helper compares the full
  derived public key with the independent pin before signing. Only the normalized public key
  is staged for file-based verification. This does not erase process memory or protect the
  runner environment; keep signing jobs isolated and never log their inputs.
  With `--provenance-out`, `--commit` and `--run-id` it also builds and verifies a local
  `nrea-release-provenance-v1` statement binding tag/commit/run id/metadata hash. In the development
  checkout the final verification requires the requested run ID, even when another run signed
  identical metadata for the same commit. A mismatch removes both new outputs. With no signing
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

## Offline handoff replay (development)

MEASURED: `python scripts/test_release_workflow.py ReleaseHandoffTests -v` passed on Linux
with the pinned signing dependencies. The test prepares inert binaries and CRLF checksum
sidecars, signs metadata with a disposable test key, and separately signs the binary
statement required by `install_signed.py`. The real workflow does **not** generate that
second signature. No production keys, release downloads or binary execution are involved.

The same revocation list applies throughout: install an approved set, refuse a revoked update
without changing the destination, accept a newer set, restore the previous binary and check
that the higher accepted version still blocks downgrade. Host selection is simulated for Linux,
macOS and Windows. This exercises header and installer logic, not native execution, Windows
ACLs, download marks, quarantine or OS code signing.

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

## Signing policy in the workflow

The publish job runs `scripts/release_workflow_sign.py --require-signing-for-stable`. For a
canonical stable tag, missing or empty signing material fails before writing either output, so
the release is never created. In the development checkout, only a canonical version with a
nonempty hyphenated pre-release suffix (such as `v1.2.3-rc.1`) qualifies for an unsigned skip.
Identifiers use ASCII letters, digits or hyphens, separated by dots. Numeric pre-release
identifiers cannot have leading zeros. A `+build` suffix alone is not a pre-release.
Supply each value option once: a second tag cannot replace the tag under review.
With no signing key, an eligible pre-release prints an explicit unsigned skip
and the workflow creates the release with `--prerelease` and an "UNSIGNED DEVELOPMENT BUILD"
note. Configuring signing material does not enable signing pre-releases: the signed format
requires a stable tag. `--require-signing` never permits an unsigned skip. Tests:
`python scripts/test_release_workflow.py` (`test_stable_tag_policy_requires_signing_only_for_stable_tags`,
`test_stable_releases_fail_closed_without_signing`).

**Owner consequence:** the next stable tag will not publish until the steps below are done.

In the development checkout, use fresh metadata and provenance output paths even for an
unsigned pre-release. The upload step uses file presence to choose the release label and
attachments. The helper therefore refuses an existing entry at either requested path before
reporting an unsigned skip. It never deletes stale files. Investigate them and retry in a
clean, private workspace; this check does not prevent changes after the helper exits.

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

## Development checkout: Linux link controls

MEASURED on Linux: `python scripts/test_release_workflow.py` passed 20 tests, including
file, nested directory and dangling link refusals. Bash `verify-all.sh` runs this suite too.
This replay did not measure Windows link handling.

## Verification performed locally

- `python scripts/test_release_workflow.py` passes (20 tests, 1 symlink test skipped on Windows).
- `python scripts/test_release_provenance.py` passes (5 tests).
- `python scripts/test_release_metadata.py` passes (31 tests).
- `python scripts/test_signed_desktop.py` passes (46 tests, 19 skipped on this host).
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
rollback resistance. `verify-release.sh` and `verify-release.ps1` optionally consume signed metadata when explicitly
passed, but default installers still do not consume signed metadata. A local signed
`nrea-release-provenance-v1` statement is generated with the metadata when the owner key is
configured, but it is not an OIDC/SLSA build-platform attestation; there is no OS code
signing/notarization or external transparency log. No universal protection claim is made.
