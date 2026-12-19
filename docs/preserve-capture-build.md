# Keep the binary that passed a native checkout exercise

Development only. The [offline collector](https://github.com/dolev159/Nrea/pull/131)
removes its temporary build tree on exit. Rebuilding later may yield a different digest.
Use this wrapper **instead** when the release reviewer needs the original tested bytes.
It requires a reviewed integration of the collector, its native prerequisites and
[checkout byte checks](https://github.com/dolev159/Nrea/pull/133). Checkouts lacking
these prerequisites must fail closed. Never run on an unreviewed checkout.

Use the same disconnected, trusted hosts and offline inputs as the collector. Set `OUT`
to a **nonexistent** directory in a stable private parent outside the pristine checkout,
with restricted ACLs on Windows. Keep temporary storage outside the checkout as well.

```powershell
python -I -B scripts/preserve_capture_build.py windows --commit $env:APPROVED_COMMIT --wheels $env:WHEELS --out $env:OUT
if ($LASTEXITCODE -ne 0) { throw 'Discard partial output; do not submit' }
```

```sh
python3 -I -B scripts/preserve_capture_build.py macos --commit "${APPROVED_COMMIT:?}" \
  --wheels "${WHEELS:?}" --out "${OUT:?}" --intel-lock "${LOCK:?}" \
  --approved-sha256 "${APPROVED_LOCK_SHA256:?}"
```

Stop on any failure and discard partial output. A successful run retains only the original
host JSON and the corresponding binary under its release name. Use the JSON **file**, not
redirected stdout. The development wrapper rechecks both exported files and rejects extra entries
before reporting success. Retain the returned `sha256` (binary) and `receipt_sha256` (exact JSON
bytes) independently of the transfer. Compare the latter with the corresponding host pin during
[signed pair review](native-receipts.md#pin-the-staged-receipt-bytes). Neither digest authenticates
the host. Keep the directory stable: these checks are not a lock.

Preserve logs and the independently approved commit separately. Transfer
only the original JSON files to the receipt-pair directory and keep binaries separate for
signed release preparation. Do not execute transferred binaries. If signing, notarization
or packaging changes the bytes, the old receipt cannot qualify the result. This is not
runner authentication, release signing or permission to publish.

MEASURED: `python scripts/test_preserve_capture_build.py` exercises modeled controls on Linux.
NOT MEASURED: Windows and Intel macOS execution. AgentRun/OpenAI assistance, not Nexus.
