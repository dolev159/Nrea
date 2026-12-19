# Maintainer and release-engineering notes

Development-checkout details moved out of the README so the front page stays focused on users.
Each entry is unchanged apart from link paths. These items describe development and release
tooling; they are not claims about the published CLI unless the linked document says so.

## Quick start

Maintainers: run the [desktop preflight](desktop-preflight.md) before a signed-install test on a Windows x64 or Intel Mac host (development checkout only).

## Pipeline

Development checkout: the [native test runner](proposals/native-checkout.md#original-build-checks) checks the original build for download marks before staging it. Use a trusted local build, never a downloaded executable.

Development checkout: [release verification](release-verification.md) checks a requested transparency ledger before updating the local freshness floor.

**Development checkout:** The signed offline installer requires [optional release metadata](release-metadata.md) to cover the same binary digests as the detached publisher signature.

Development checkout: [release preparation](release-workflow-signing.md#cross-platform-packaging-replay-development-checkout) checks each copied Linux, Windows and macOS header against its destination name. Matching checksums alone cannot detect swapped platform labels. This does not authenticate a publisher.

**Development checkout:** `python scripts/release_metadata.py verify --max-validity-days DAYS`
can require an expiry and cap the signed lifetime of [offline release metadata](release-metadata.md#verify-metadata).
This is an optional verifier policy, not a default installer check.

Development checkout: [release provenance](release-provenance.md#metadata-snapshot) binds the exact metadata bytes verified against the assets.

**Development checkout:** [Signed installer recovery](installation.md#desktop-signed-install-development-checkout) checks Windows and macOS download marks when creating or restoring a backup.

**Verify downloads before execution:** Development verifiers can [pin an independently approved ledger snapshot](release-verification.md#pin-the-download-ledger-snapshot-development-checkout). Use [regular files for the publisher key and signature](release-verification.md#publisher-signature-and-rollback-floor) on the development checkout. For signed metadata, use a [trusted Python environment](release-verification.md#isolated-policy-checks) with `cryptography` available under `-I`. Both development verifiers default to the installer tag `v1.0.0`. `bash scripts/verify-release.sh --version v1.0.0 --skip-smoke` checks all expected release files without running them. For Linux, pin an independently trusted digest before allowing smoke checks ([release verification](release-verification.md)). Same-release checksums alone do not establish publisher identity. The development Bash verifier accepts a detached signature or [signed metadata](release-verification.md#verify-workflow-metadata-before-smoke) with an independent publisher key and minimum version. Use `--metadata FILE` to check the resolved tag and all binaries and checksum files before smoke tests. This opt-in check does not mean published releases are signed.

The development [Linux smoke check](release-verification.md#what-the-scripts-verify) rejects incomplete scans and requires the generic fixture’s source map, shipped source and development configuration findings. A nonempty findings list alone is not enough.

In the development Bash verifier, `--version latest` requires a stable tag explicitly marked as a non-prerelease. To inspect a preview without running it, specify its exact tag and use `--skip-smoke`.

## Latest verified evidence

Development checkout: [ledger rejection memory](release-ledger.md#rejection-memory-control) measures malformed inputs separately from successful signature verification.

Development checkout: [Python manifest rejection cost](archive/EVIDENCE-INDEX.md#python-verifier-rejection-cost) compares diagnostic allocation before and after enforcing the file limit on the decoded array.

For the [desktop and writer replay](archive/EVIDENCE-INDEX.md#desktop-and-writer-replay), distinguish the hosted draft checks from local tests with follow-up proposals. Neither is a signed-install receipt. The development [desktop intake tools](receipt-intake.md) support isolated Python (`-I`) and reject repeated approval options before reading exports or staging ZIPs.

## How NREA compares

Development checkout: overlapping [freshness floor updates](release-metadata.md#concurrent-floor-updates) fail instead of overwriting a newer rollback decision.

## Agent and MCP usage

Development checkout, no provider required: `python scripts/summarize-ai-runs.py --input benchmarks/raw --fail-on-skipped --markdown summary.md` separates complete, partial, incorrect and inconclusive reconstructions. A timeout is not evidence that code is protected. See [benchmark methodology](benchmark-methodology.md), [statistical methods](statistical-methods.md) and [human benchmark harness](human-benchmark.md) (human outcomes **NOT MEASURED**).

Development checkout: [release JSON diagnostics](release-metadata.md#unknown-field-diagnostics) reject unknown top-level fields without repeating their names in logs.

## Post-quantum experimental additions

Maintainers: [check an Intel dependency proposal](installation.md#review-an-intel-mac-pin-file-before-installation) against desktop versions before installing. The development check supplies no Intel wheels or approval.

Maintainers: [check an Intel dependency proposal](installation.md#review-an-intel-mac-pin-file-before-installation) against desktop versions before installing. The development check supplies no Intel wheels or approval.

Development only: [stage the independently approved Intel wheelhouse](intel-wheel-lock.md#stage-the-independently-approved-inputs-development-only) before offline capture. The Intel wheel and receipt-pair helpers try to clean up failed writes; never reuse partial output.

## Security boundaries and non-goals

**Development checkout:** The [local release ledger](release-ledger.md#check-an-independently-approved-snapshot) accepts `verify --expected-head` for an independently approved snapshot. This checks a local handoff, not public transparency or publisher identity.

Development checkout: the [local release ledger](release-ledger.md#artifact-snapshots) records digests from the same bytes it validates. Ledger membership alone does not establish publisher trust.

Development checkout: the [Python verifier](../integrations/python-verifier/README.md#input-stability) checks for file replacement while loading trusted keys, manifests, signatures and payloads. Verify in a private, stable directory.

Development checkout: the signed installer checks [ledger membership](release-ledger.md#integration-with-installer-and-release-verifiers) against the same metadata bytes it verifies.

Development checkout: [release ledger writers](release-ledger.md#concurrent-writers) now reject overlapping appends. Verify the recorded head before retrying an interrupted write.
**Signed offline installer (development):** Keep release inputs in a trusted, stable directory. The installer checks the selected file's identity during copying and rechecks download marks before accepting the copy. If staging fails, obtain a fresh verified set; do not clear quarantine or zone information to retry.

The development [metadata CLI](release-metadata.md#status-and-scope) rejects repeated single-value options. Remove duplicate pins from wrappers rather than appending overrides.


**Release publishers (development):** [sign both offline installer inputs](release-metadata.md#sign-both-offline-installer-inputs-development) with `python3 -I scripts/release_metadata.py sign --bundle-dir ...` on an approved release set. This does not publish files, distribute trust anchors or sign operating-system packages. The [ledger reader](release-ledger.md#artifact-snapshots) rejects file substitutions between inspection and open. The [offline installer](installation.md#optional-signed-release-metadata-gate) can require an independently approved ledger head before activation.

## Testing and reproduction

Release signing: stable tags now [require signed metadata](release-workflow-signing.md#signing-policy-in-the-workflow) in the hosted workflow. Development integration: [verify the approved run with signed revocations](release-provenance.md#signed-revocation-checks); that proposal does not change the hosted workflows.

Development checkout: [offline native capture](offline-desktop-capture.md) requires approved dependencies ([Intel lock](intel-wheel-lock.md)). For hosted results instead, use [receipt intake](receipt-intake.md). Neither path qualifies a release by itself.

**Development · Linux SDK replay:** `cargo test -p nrea-cli --test sdk_rust_replay -- --nocapture` runs the [Node and Python verifiers](sdk-verifiers.md) against Cargo's own CLI, without a separate release build. Install Node and Python with `cryptography` first. Missing prerequisites are reported as unmeasured locally and fail the Linux GitHub Actions gate. A skipped SDK suite is not a successful replay.

**Development checkout:** On Linux x86-64 with Bash and an activated Python 3.12 virtual environment containing `cryptography` and `jsonschema`, run `python scripts/offline_release_evidence.py > release.json`. The [runner](../scripts/offline_release_evidence.py) sends diagnostics to stderr and returns nonzero for empty, skipped or failing suites. See [incomplete suites](testing.md#offline-release-summary) for provenance, checkout controls and platform skips. Desktop fixtures are modeled, not native installation evidence.

Development checkout: the [native installation smoke test](proposals/native-checkout.md#publisher-control-before-execution) checks rejection of a different publisher before executing a signed test build. Intel macOS requires `--require-publisher` for this control; checksum-only results do not count. Use [direct receipt capture](proposals/native-checkout.md#capture-signed-install-evidence) to avoid shell redirection and preserve an existing result.

Development checkout: the [native inventory control](proposals/native-checkout.md#inventory-consistency) rejects contradictory file counts and missing signature evidence, even when a report claims success.
Development only: [select Windows and Intel Mac receipt artifacts from the same workflow attempt](receipt-attempt.md).
Development only: [prepare offline Windows x64 wheels](windows-wheel-staging.md) before native receipt collection.

Development checkout: `python scripts/validate-schemas.py nrea-release-metadata.json`
checks [release metadata structure](release-metadata.md#status-and-scope), not publisher trust.

Development checkout: [match native test receipts to signed release binaries](native-receipts.md)
without executing the artifacts. For Windows x64 and Intel macOS alone, use the [signed pair check](native-receipts.md#windows-and-intel-mac-handoff). [Pin the release commit and run](native-receipts.md#pin-the-release-build) when signed provenance is available. Receipts still require independent review.

Development [provenance commands](release-provenance.md#cli) reject repeated value options instead of silently using the last release pin or key.

Development only: [replay offline receipt intake](testing.md#offline-release-summary) with synthetic archives before collecting native evidence.

For pending reviews, [replay installer and desktop checks together](archive/EVIDENCE-INDEX.md#installer-and-receipt-replay). These fixture checks do not certify native installations or change the released binaries.

Development only: [check Intel wheel payloads](intel-payload-review.md) before independent approval.

Development only: [retain the exact tested desktop build](preserve-capture-build.md) for offline release review.

Development [offline desktop capture](offline-desktop-capture.md) gives pip a private copy of the approved wheels, not the transfer directory. Native execution still requires the corresponding host.

For a [read-only Java benchmark replay](java-reconstruction.md#jdk-replay-gate) on a development checkout, run `python scripts/jdk_fixture_contract.py` with a full JDK.

## Limitations

Development checkout: an unreadable directory or exhausted entry budget now fails the [Python inventory check](../integrations/python-verifier/README.md#inventory-completeness). A partial walk cannot establish file integrity.

Development checkout: [native installer checks](proposals/native-checkout.md) reject translated Windows and macOS processes before testing a local build. This is not host attestation.

Development checkout: [release metadata](release-metadata.md#local-key-and-floor-inputs) rejects a key or freshness floor replaced between inspection and opening. Keep both in trusted directories.

Maintainers can [stage native receipt archives](installation.md#stage-native-job-artifacts-for-review) offline on the development checkout. Matching archive hashes do not establish native execution.

Before [offline desktop capture](offline-desktop-capture.md), supply each approval and path only once and [check the reviewed checkout](checkout-bytes.md) for tracked byte changes and, on POSIX, owner execute-bit changes.

For maintainers: the [manual desktop receipt proposal](proposals/desktop-receipts.md) explains how to collect test-signed installer results. It is not active CI; Intel dependency review is still required. The [offline selector](receipt-attempt.md) checks repository IDs on the run and both artifacts before reporting download IDs. For signed pair review, [pin both staged JSON digests](native-receipts.md#pin-the-staged-receipt-bytes) separately from the release build.

Development [receipt matching](native-receipts.md#signed-revocations-during-matching) rejects repeated approval inputs and can check signed revocations for the metadata key and tag. During release verification, keep inputs private and stable. The [development digest checks](release-verification.md#stable-inputs-during-hashing) reject observed file swaps, but do not lock files.

For Windows x64 receipt preparation, [offline wheel staging](windows-wheel-staging.md) now attempts cleanup after interrupted writes. Treat any failed output as unusable.
