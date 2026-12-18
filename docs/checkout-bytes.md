# Verify tracked bytes before native collection

Development only. In a trusted, stationary checkout, compare the on-disk files with the
independently approved Git commit. Run from a separately reviewed copy of the checker if
checking another checkout. Review the source and trust the Git executable, object store,
configuration and filesystem first. This is not a sandbox, signature or atomic snapshot.

```sh
python3 -I -B scripts/check_checkout_bytes.py "${CANDIDATE:?}" --commit "${APPROVED_COMMIT:?}"
```

Require success before building and repeat before accepting any [local capture](https://github.com/dolev159/Nrea/pull/131).
Stop on failure. Use a fresh checkout with `core.autocrlf=false`, no custom checkout filters,
no ignored files and all build products outside the tree. Do not change the approved files to
make the check pass. Legitimate line-ending conversion also fails byte equality.

Git status alone can omit tracked edits under index flags. The checker additionally walks the
approved commit tree without replacement objects and compares regular files with Git blob IDs
using Git's SHA-1 object format, not a publisher signature. It rejects symlinks, reparse points
and submodules. On POSIX it compares the owner execute bit with Git's `100755` or `100644`
mode even if Git status ignores permission changes. Windows does not have this check;
`executable_bits_checked` is false there. It does not attest other permissions, ACLs,
dependencies, toolchains, concurrent changes,
compiled output or native execution. No receipt is written.

**MEASURED** on Linux with the development checker: the command above accepted the
unmodified `7e06ebd52865c2d2d1e9b1ef4548a3f67b877482` worktree (1972 tracked files,
101960436 bytes). In a disposable worktree, applying `git update-index --assume-unchanged`
to each file separately hid `chmod u-x scripts/verify-release.sh` and `chmod u+x Cargo.toml`
from `git status --porcelain --untracked-files=all --ignored`. The checker rejected both
and accepted the restored tree. This is checkout evidence only.

**Earlier replay** (MEASURED on Linux): `python3 -B scripts/test_check_checkout_bytes.py` passed 6 tests.
On a disposable worktree of `53539cd736c1835c3de7d1fa0f384cd04ce5c893`, the command above
accepted 1890 tracked files (100612755 bytes). With `git update-index --assume-unchanged Cargo.toml`
and an appended newline, `git status --porcelain --untracked-files=all --ignored` was empty but
the checker failed. After restoring the file and clearing the flag, `git update-index --skip-worktree Cargo.toml` and a same-size
version edit also failed the check despite empty status. Never use these modified trees for collection.
AgentRun/OpenAI assistance, not Nexus evidence.
