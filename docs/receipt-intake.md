# Stage a reviewed desktop attempt offline

Development only. Requires the [attempt selector](https://github.com/dolev159/Nrea/pull/121),
[job checks](https://github.com/dolev159/Nrea/pull/128) and [ZIP stager](https://github.com/dolev159/Nrea/pull/108)
in the same reviewed checkout. Without them the command refuses to stage. No workflow is activated.

1. Review the exact collection workflow, both native runner images, successful logs and upload digests.
   Use a private, stable directory. Save fresh, unedited UTF-8 GitHub API exports for the same
   collection run as `run.json`, `jobs.json` (attempt-specific) and `artifacts.json`. Follow the
   job and attempt instructions linked above. Do not commit exports or use a release run ID.
2. Use the selector to identify both artifact IDs. Download each **original ZIP** to the same
   directory as `<numeric-id>.zip`. Do not unzip or repackage. Compare with the independently
   retained upload digests. Supply the approved revision and collection IDs independently.
3. From the reviewed checkout, with a fresh output path under a trusted private parent:

```sh
python3 -I scripts/receipt_intake.py "${EXPORTS:?}" --out "${PAIR:?}" \
  --commit "${APPROVED_COMMIT:?}" --run-id "${RUN_ID:?}" --attempt "${ATTEMPT:?}"
```

Stop on failure. The command checks both exports against the same pins, selects the original ZIPs
by ID and passes the selected hashes directly to staging. It prints job links, artifact IDs and
hashes, not raw exports. **Staged does not mean authenticated.** The inputs must be trustworthy.
Continue with the [signed pair review](https://github.com/dolev159/Nrea/pull/99), independently
pinning the release build. Native execution and publisher authenticity: **NOT MEASURED** here.
