# Review native jobs before selecting receipt artifacts

Development only. The [collection workflow](https://github.com/dolev159/Nrea/pull/105) is a proposal. **NOT MEASURED** on Windows or Intel macOS. A green workflow alone does not show whether both hosts actually ran the required steps on the same attempt.

After owner review and dispatch, save the attempt-specific jobs response in a private directory with a UTF-8 preserving shell. Supply the approved collection revision, run ID and attempt independently, not from the export. Never commit raw job exports.

```sh
gh api "repos/dolev159/Nrea/actions/runs/${RUN_ID:?}/attempts/${ATTEMPT:?}/jobs?per_page=100" > jobs.json &&
python3 -I "${CHECKOUT:?}/scripts/receipt_jobs.py" jobs.json \
  --commit "${APPROVED_COMMIT:?}" --run-id "$RUN_ID" --attempt "$ATTEMPT"
```

Stop on a nonzero exit. Require the exact proposed runner labels and the [reviewed sequence](proposals/desktop-receipts.patch): pinned checkout and Python setup, preflight, pinned Rust toolchain action, build/collection and pinned upload. The checker allows runner setup, corresponding post-action cleanup and completion, with strictly increasing step numbers (gaps are fine). Unexpected steps or changed pins require review, not editing the export. Run `python scripts/test_receipt_jobs.py` to check the contract against the proposal offline. Inspect both returned job links for the actual runner image, architecture, tested revision and artifact digests. Labels and step names are not proof of hardware or of what commands ran.

Use the **same pins** for [run and artifact selection](https://github.com/dolev159/Nrea/pull/121), then compare the original ZIP digests. The jobs check trusts local API exports. It neither creates nor authenticates a receipt, verifies a release, nor substitutes for reviewing the workflow and logs.
