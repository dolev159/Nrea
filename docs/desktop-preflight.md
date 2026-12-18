# Check the signed installer environment before building

Development only. Use the same account, temporary volume and reviewed CPython 3.13 x64
virtual environment intended for the [native checkout](proposals/native-checkout.md).
Install only independently reviewed, hash-pinned dependencies. If no suitable Intel wheels
are available, stop. Never substitute ARM wheels or disable package verification.

From a trusted checkout on the corresponding **physical architecture**, run one command:

```text
python -I scripts/desktop_preflight.py windows
python3 -I scripts/desktop_preflight.py macos
```

Require exit zero and `preflight_passed: true`. The probe signs and verifies a fixed message
with an ephemeral key. It uses the installer lock and permission checks inside a fresh private
temporary directory. It tests an unmarked text file, writes and reads back a Windows zone
stream or macOS quarantine attribute on that disposable file, then requires explicit installer
rejection. A failed inspection is not positive detection. No release files are read or changed.

On failure check the interpreter architecture and dependencies, temporary directory ownership,
Windows ACL inheritance and stream support, or macOS `xattr` availability. Do not relax permissions
or clear marks on real inputs. Rerun on the intended host. This does not establish native CPU
execution, validate dependency hashes, build or install the CLI, or produce a receipt. Review
native runner identity separately and retain the real install logs and artifacts.
