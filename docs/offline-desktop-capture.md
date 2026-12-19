# Collect a native checkout receipt without a hosted workflow

Development only. This is an **alternative local collection path**, not a GitHub Actions run.
It never produces a jobs export, artifact ID or workflow attestation. Do not feed a local
receipt into the hosted attempt selector. Native execution: **NOT MEASURED** in this change.

Use a pristine, independently reviewed checkout containing the [process checks](https://github.com/dolev159/Nrea/pull/104),
[preflight](https://github.com/dolev159/Nrea/pull/125), [direct capture](https://github.com/dolev159/Nrea/pull/97),
[build snapshot](https://github.com/dolev159/Nrea/pull/118) and [inventory checks](https://github.com/dolev159/Nrea/pull/119).
The integration draft also requires [exact checkout bytes](checkout-bytes.md) before and after building.
Review the source **before** running it: checking Git state cannot make untrusted code safe.
Use trusted tools, local configuration and a prepopulated Cargo cache matching `Cargo.lock`.
Disconnect network access for an offline trial. Cargo frozen mode is not a sandbox for build scripts.

On each physical host use native x64 CPython 3.13. Keep the trusted local wheel directory, an
empty private output directory and temporary workspace outside the checkout. No ignored files
(including bytecode caches) are allowed inside it. Record the machine, reviewed commit, tool
versions and complete command results separately. Use the same approved commit on both machines.

The collector and [build preservation wrapper](preserve-capture-build.md) accept each
approval and path option only once, including when the values agree. A duplicate is a
usage error before temporary directory creation, installation or build. Check any
wrapper arguments instead of appending overrides.

Windows x64 (PowerShell; set the environment variables first):

```powershell
python -I -B scripts/offline_desktop_capture.py windows --commit $env:APPROVED_COMMIT --wheels $env:WHEELS --out $env:OUT
```

Intel macOS additionally requires the [lock policy](https://github.com/dolev159/Nrea/pull/114),
an independently reviewed [Intel rebuild and lock](https://github.com/dolev159/Nrea/pull/130),
and its separately retained **lock** digest. Never substitute an ARM wheel or downgrade.

```sh
python3 -I -B scripts/offline_desktop_capture.py macos --commit "${APPROVED_COMMIT:?}" \
  --wheels "${WHEELS:?}" --out "${OUT:?}" --intel-lock "${LOCK:?}" \
  --approved-sha256 "${APPROVED_LOCK_SHA256:?}"
```

Before creating the environment, capture now copies only the required, digest-checked
wheels to a private temporary directory. Pip sees that copy, not transfer media, HTML
indexes or unrelated packages. Pip configuration files are disabled for the subprocesses.
Use the [Windows staging set](windows-wheel-staging.md) or the [Intel candidate lock](intel-wheel-lock.md)
with one approved digest per package, the matching Intel cffi and portable pycparser
wheels, and exactly one matching thin Intel cryptography wheel. Extra Intel builds must
be reviewed separately. A matching digest does not make a wheel trustworthy. Keep the
host offline; this is not network isolation.

The command installs only explicitly pinned local wheels into a temporary environment, checks
installed dependencies with `pip check`, runs preflight, builds with `cargo build --frozen` and
rechecks the checkout before invoking the signed installer exercise. Only the native exercise
writes `windows.json` or `macos.json`. Discard output on any error. Keep the originals private.
Use [signed pair review](https://github.com/dolev159/Nrea/pull/99) separately: the final signed
asset bytes may differ from a local build. Mismatches must block release qualification.

Test sequencing on Linux with `python3 scripts/test_offline_desktop_capture.py`. These are
modeled controls, not native receipts. AgentRun / OpenAI assistance, not Nexus evidence.
