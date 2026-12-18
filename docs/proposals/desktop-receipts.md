# Collect native desktop receipts without shell redirection

**Proposal, not deployed. Native execution NOT MEASURED.** This [manual workflow patch](desktop-receipts.patch)
is separate from the [checkout smoke proposal](native-checkout.md). The latter's checksum-only
Mac result cannot qualify for the signed pair. This job tests a trusted local build with disposable
signing keys. It neither downloads nor publishes a release. It does not prove who built the files.

## Before dispatch

- Review and integrate [direct capture](https://github.com/dolev159/Nrea/pull/97) and the
  [native process checks](https://github.com/dolev159/Nrea/pull/104) on the revision to test.
  Missing helpers or unsupported options must stop collection. Use trusted refs only: a workflow
  running from an untrusted ref could change its own checks.
- Review the Windows CPython 3.13 x64 hashes in `scripts/signed-desktop-requirements.txt`.
  **Intel is blocked** until an independently reviewed `scripts/signed-intel-requirements.txt`
  exists on that revision with exact versions and approved hashes for all dependencies, available
  as Intel-compatible wheels. Never substitute Apple Silicon pins or remove `--require-hashes`.
- The proposed job now runs `pip check` and [desktop preflight](../desktop-preflight.md)
  in the pinned virtual environment before Rust setup. Confirm both succeeded in each job log.
  A failed dependency check, signature self-test, lock, permission or download-mark probe must
  stop that job. Preflight uses disposable data and cannot stand in for the install receipt.
- Owner only: inspect the patch, run `git apply --check docs/proposals/desktop-receipts.patch`
  and `python scripts/test_receipt_dispatch.py` before adopting it in a separate workflow review.
  The manual workflow must be available on the default branch and selected ref. Confirm runner
  availability and cost before dispatch. This proposal does not enable or dispatch anything.

## Collect and review

1. In Actions select **Desktop receipt collection** → **Run workflow**, choose the reviewed ref
   and supply its independently approved full lowercase commit as `approved_commit`. A moving ref
   or mismatch stops the job. Also supply `windows_lock_sha256` and `intel_lock_sha256`
   from independent review of the two requirements files above. Use lowercase SHA-256 of
   the exact LF bytes, not a wheel hash. Each job checks its own file before creating the
   environment; pip installs only the checked snapshot with dependency resolution disabled.
   A changed lock requires new approval, not a digest copied from a failing job. Confirm
   both jobs actually ran on the specified native hosts.
2. Retain each job URL, runner image, revision, attempt and original artifact digest. Download
   `native-windows-…` and `native-macos-…` from the **same successful attempt**. Extract just
   `windows.json` and `macos.json` into an empty private `pair/` directory. Never edit them.
   An isolated successful job is useful for diagnostics but is not a pair. Rerun both jobs after a failure.
3. Follow the [pinned build handoff](https://github.com/dolev159/Nrea/pull/99) with the
   [signed pair checker](https://github.com/dolev159/Nrea/pull/95). Pin the release workflow run,
   **not** this collection run. Verify all asset bytes, signatures, freshness and revocations.
   A rebuild, signing step or packaging change may change a digest: stop and retest the exact
   trusted final binaries rather than accepting a version match. The receipts are not attestations.

AgentRun / OpenAI Codex assistance, not Nexus evidence.
