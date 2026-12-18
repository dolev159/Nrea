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

## Latest verified evidence

Development checkout: [ledger rejection memory](release-ledger.md#rejection-memory-control) measures malformed inputs separately from successful signature verification.

Development checkout: [Python manifest rejection cost](../EVIDENCE-INDEX.md#python-verifier-rejection-cost) compares diagnostic allocation before and after enforcing the file limit on the decoded array.

## How NREA compares

Development checkout: overlapping [freshness floor updates](release-metadata.md#concurrent-floor-updates) fail instead of overwriting a newer rollback decision.

## Agent and MCP usage

Development checkout, no provider required: `python scripts/summarize-ai-runs.py --input benchmarks/raw --fail-on-skipped --markdown summary.md` separates complete, partial, incorrect and inconclusive reconstructions. A timeout is not evidence that code is protected. See [benchmark methodology](benchmark-methodology.md), [statistical methods](statistical-methods.md) and [human benchmark harness](human-benchmark.md) (human outcomes **NOT MEASURED**).

Development checkout: [release JSON diagnostics](release-metadata.md#unknown-field-diagnostics) reject unknown top-level fields without repeating their names in logs.

## Post-quantum experimental additions

Maintainers: [check an Intel dependency proposal](installation.md#review-an-intel-mac-pin-file-before-installation) against desktop versions before installing. The development check supplies no Intel wheels or approval.

## Security boundaries and non-goals

**Development checkout:** The [local release ledger](release-ledger.md#check-an-independently-approved-snapshot) accepts `verify --expected-head` for an independently approved snapshot. This checks a local handoff, not public transparency or publisher identity.

Development checkout: the [local release ledger](release-ledger.md#artifact-snapshots) records digests from the same bytes it validates. Ledger membership alone does not establish publisher trust.

Development checkout: the [Python verifier](../integrations/python-verifier/README.md#input-stability) checks for file replacement while loading trusted keys, manifests, signatures and payloads. Verify in a private, stable directory.

Development checkout: the signed installer checks [ledger membership](release-ledger.md#integration-with-installer-and-release-verifiers) against the same metadata bytes it verifies.

Development checkout: [release ledger writers](release-ledger.md#concurrent-writers) now reject overlapping appends. Verify the recorded head before retrying an interrupted write.
**Signed offline installer (development):** Keep release inputs in a trusted, stable directory. The installer checks the selected file's identity during copying and rechecks download marks before accepting the copy. If staging fails, obtain a fresh verified set; do not clear quarantine or zone information to retry.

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

## Limitations

Development checkout: an unreadable directory or exhausted entry budget now fails the [Python inventory check](../integrations/python-verifier/README.md#inventory-completeness). A partial walk cannot establish file integrity.

Development checkout: [native installer checks](proposals/native-checkout.md) reject translated Windows and macOS processes before testing a local build. This is not host attestation.

Development checkout: [release metadata](release-metadata.md#local-key-and-floor-inputs) rejects a key or freshness floor replaced between inspection and opening. Keep both in trusted directories.

Maintainers can [stage native receipt archives](installation.md#stage-native-job-artifacts-for-review) offline on the development checkout. Matching archive hashes do not establish native execution.
