# Select both native artifacts from one attempt

Development only. This is an offline consistency check for the [proposed manual workflow](https://github.com/dolev159/Nrea/pull/105), not a deployment or an attestation. Do not use a release run ID. Review both native job logs, runner images and the exact workflow revision first. Require both jobs to have succeeded on the same attempt. If only a failed job was rerun, rerun the whole matrix instead of mixing artifacts.

In a private directory use the GitHub CLI to save fresh API exports. Keep them private; they may contain account information. Supply the approved commit, collection run ID and attempt independently. For jobs review, artifact selection and intake, copy the run ID and attempt exactly: positive ASCII decimal numbers of at most 32 digits without leading zeros, signs, spaces or separators. Use a shell that preserves UTF-8 bytes:

```sh
gh api "repos/dolev159/Nrea/actions/runs/${RUN_ID:?}" > run.json &&
gh api "repos/dolev159/Nrea/actions/runs/$RUN_ID/artifacts?per_page=100" > artifacts.json &&
python3 -I "${CHECKOUT:?}/scripts/receipt_attempt.py" run.json artifacts.json \
  --commit "${APPROVED_COMMIT:?}" --run-id "$RUN_ID" --attempt "${ATTEMPT:?}"
```

Require the numeric repository ID `1499273379` for both the repository and head repository in the run and in each selected artifact’s `workflow_run`. A matching name alone is insufficient. If either ID is missing or different, stop and review the original exports; do not fill in fields by hand. This consistency check does not authenticate the exports.

When a selected artifact reports `size_in_bytes`, selection rejects a non-integer, empty or oversized ZIP before download. An omitted size remains compatible with older exports. Always enforce the [staging limit](../scripts/stage_receipt_pair.py) on the original bytes; metadata alone cannot bound a download.

Require exit zero. The listing must fit one page. Each selected ID must occur only once across the entire listing, including older attempts and unrelated names: intake uses the ID alone to locate the ZIP. An older attempt may have the same bytes under a different ID. Use each returned ID to download the original ZIP from that run and its `digest` as the corresponding ZIP pin in [pair staging](https://github.com/dolev159/Nrea/pull/108). Do not repackage or edit either file. Compare against retained upload digests separately. Stop if any differ. The script trusts the exports; it cannot verify a job, a ZIP or a release. Follow the [signed release handoff](https://github.com/dolev159/Nrea/pull/99) separately. No approved Intel wheels or native run means **NOT MEASURED**.
