# First run: find a debug file and verify a signed copy

Start in a **new, empty, private directory outside your project**. Use an approved
[installation](installation.md) on PATH or replace `nrea` with the absolute path to your
trusted build. Check `nrea --version` first. You do not need a game engine, Node or a real app.
Run commands one at a time in Bash or PowerShell. `--no-config` ignores project defaults.

## 1. Make a tiny release and scan it

```sh
mkdir release
echo playable > release/game.dat
echo placeholder > release/game.pdb
nrea --no-config scan release --fail-on medium --json scan.json
```

**Expect exit 1.** Check `$?` in Bash or `$LASTEXITCODE` in PowerShell immediately after the
command. Open `scan.json`: look for `NREA-DBG-001` on `game.pdb` and check that
`completeness.complete` is true. The filename triggers this rule; the placeholder is not a real
symbol file. The policy gate stopped the release, not the scan. An incomplete scan needs review.

## 2. Preview the staging plan

```sh
nrea --no-config protect release --output staged --private-dir symbols --dry-run --json plan.json
```

Expect exit 0. Open `plan.json` and find the planned `archive` action for `game.pdb`.
The requested report exists; `staged` and `symbols` should not. A preview is not a verified build.

## 3. Sign and verify

```sh
nrea --no-config keygen --out demo-private.json --public-out demo-public.json
nrea --no-config protect release --output staged --private-dir symbols --sign-key demo-private.json
nrea --no-config verify staged --public-key demo-public.json --require-signature --json verified.json
```

Expect exit 0 for each command. The original files are still in `release`. The staged copy
contains `game.dat` and manifest metadata; the debug file is in `symbols`, **not** in `staged`.
In `verified.json`, check both `ok` and `signature_trusted`. Never ship the private key or the
symbol archive. In production, distribute the trusted public key independently of the release.

## 4. See a verification failure

```sh
echo changed >> staged/game.dat
nrea --no-config verify staged --public-key demo-public.json --require-signature --json changed.json
```

**Expect exit 1** and a `modified` issue for `game.dat` in `changed.json`. The signature covers
the inventory, not a guarantee that files will never change. Discard this demonstration directory,
including the disposable keys, after review. Do not publish the modified copy.

## If your result differs

| Symptom | Next action |
|---|---|
| Command not found | Use the full executable path. In PowerShell use `&` before a quoted path. |
| Exit 2 | Read stderr. Check arguments, file permissions and paths; do not treat this as a finding. |
| Non-empty output or private archive | Keep the previous build intact. Start in a fresh directory with separate source, staging and symbol paths. |
| Key already exists | Stop. Do not overwrite a real key. Create a new disposable workspace. |
| Signature not trusted | Check the independent public key and the selected build. Do not drop the signature requirement. |

Next, [try the JavaScript sample](fixtures-javascript-demo.md) or [choose a policy](cli-reference.md).
For your own build, test the staged application before shipping. Integrity verification is not a
functional test. The [CLI integration test](../crates/nrea-cli/tests/first_run.rs) checks these commands.
