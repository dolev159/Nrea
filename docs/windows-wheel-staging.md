# Prepare a Windows x64 receipt host (development checkout)

Use a trusted transfer machine with pip. Review `scripts/signed-desktop-requirements.txt`
and current advisories first. The following POSIX example makes the Windows-only marker
unconditional **in a temporary copy** so a non-Windows downloader also obtains pywin32.
Use a new private directory outside the checkout. Only the download step uses the network.

```sh
set -eu
sed "s/ ; sys_platform == 'win32'//" scripts/signed-desktop-requirements.txt >"${WORK:?}/windows.txt"
python3 -I -m pip --isolated --disable-pip-version-check download --no-deps --no-cache-dir \
  --require-hashes --only-binary=:all: --platform win_amd64 --python-version 313 \
  --implementation cp -r "$WORK/windows.txt" -d "$WORK/incoming"
python3 -I -B scripts/stage_windows_wheels.py "$WORK/incoming" --out "$WORK/transfer"
```

On the offline Windows machine, use the independently approved checkout. Stage again from
transfer media into a **new** directory under a stable private parent with restricted ACLs.

```powershell
python -I -B scripts/stage_windows_wheels.py $env:TRANSFER --out $env:WHEELS
if ($LASTEXITCODE -ne 0) { throw 'Stop; do not use partial output' }
```

On write failure or interruption the stager attempts to remove the files it created and
then the empty output directory. This is not atomic. Keep the private parent stable;
if anything remains after a failure, inspect it separately and retry with a fresh path.
Never pass partial output to capture.

Only the reviewed filenames and digests are copied. Extra files, including HTML indexes,
are not passed to pip. Keep the staged directory private and unchanged. Follow the
[offline capture procedure](https://github.com/dolev159/Nrea/pull/131) with native x64
CPython 3.13. Do not remove pip's installation hash checks.

MEASURED on Linux: download and staging above; compare with `diff -qr "$WORK/incoming" "$WORK/transfer"` in a fresh workspace. Regression tests: `python3 scripts/test_stage_windows_wheels.py`.
NOT MEASURED: Windows execution, installation or receipts. AgentRun/OpenAI, not Nexus.
