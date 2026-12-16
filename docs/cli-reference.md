# NREA CLI reference

`nrea` is the local command-line interface for NREA. It runs offline and
prints a shell completion script on demand. No external crates, network calls,
or telemetry are involved.

## Starter policy presets (`nrea init`)

`nrea init` writes a full starter `nrea.policy.json` (schema version `1.0`) in
`--dir` (default `.`). With no `--preset` it keeps the existing behavior:
`--profile` defaults to `standard` (`nrea-standard`).

```text
nrea init [--dir <dir>] [--profile <profile>]
nrea init [--dir <dir>] --preset <game|app|agent|strict> [--generate-keys] [--force]
nrea init --list-presets
```

`--list-presets` prints the presets below and exits `0` without creating or
writing any file. `--preset` and `--profile` cannot be combined (exit `2`);
unknown presets are usage errors (exit `2`). The existing `--force` overwrite
guard and `--generate-keys` behavior apply unchanged.

| Preset | Base `profile` | Truthful starter defaults written |
| --- | --- | --- |
| `game` | `standard` | Standard protections (archive/remove sources, maps, debug symbols, dev configs, internal docs, sensitive metadata/assets in a staged copy; unsigned manifest; `fail_on: high`; `require_signature: false`), plus game container globs `**/*.pck`, `**/*.utoc`, `**/*.ucas` added to `assets.internal_globs` and `**/MonoBleedingEdge/**` added to `scan.ignore_globs` to suppress known vendored Unity Mono runtime false positives (suppressions are counted in scan completeness notes). |
| `app` | `standard` | Standard profile unchanged: staged removal/archival of shipped sources, maps, debug symbols, dev configs, internal docs, sensitive metadata and sensitive assets; unsigned manifest; `fail_on: high`; `require_signature: false`. |
| `agent` | `standard` | Standard protections with a stricter medium-severity gate (`verification.fail_on: medium`); still writes an unsigned manifest and does not require a signature. |
| `strict` | `hardened` | Hardened profile: `protect.sign_manifest: true` and `verification.require_signature: true` (pass `--generate-keys`, then `--sign-key` to `protect`/`harden`/`attest` and `--public-key` to `verify`), `verification.fail_on: medium`, and `protect.remove_prohibited_globs` for `**/*.pdb`, `**/*.map`, `**/src/**`. |

The policy `name` is `nrea-<preset>` (`nrea-game`, `nrea-app`, `nrea-agent`,
`nrea-strict`) while `profile` stays one of the schema's profiles
(`standard` or `hardened`). Generated files are validated by the policy loader
and the policy schema; they are editable starter defaults, not absolute
protection or a guarantee that every stack is covered. The planner's
`nrea plan --policy` flag still accepts only `audit|standard|hardened|custom`;
presets are starter-policy generators, not planner profiles.

## Shell completions

```text
nrea completions <shell>
```

Supported shells: `bash`, `zsh`, `fish`, `powershell`.

The command writes a completion script to stdout and exits `0`. An unknown or
missing shell is a usage error and exits `2`.

The scripts are generated from the CLI's own clap command tree, so they cover
all current subcommands (including nested `assets` and `ai` subcommands) and
long flags (plus `-h`/`--help` and root `-V`/`--version`).

### Bash

```bash
# Try it in the current shell:
source <(nrea completions bash)

# Persist it:
mkdir -p ~/.local/share/bash-completion/completions
nrea completions bash > ~/.local/share/bash-completion/completions/nrea
```

### Zsh

```zsh
# Persist it in a directory on your $fpath (run compinit first):
mkdir -p ~/.zsh/completions
nrea completions zsh > ~/.zsh/completions/_nrea
# Add to ~/.zshrc if needed:
fpath=(~/.zsh/completions $fpath)
autoload -Uz compinit && compinit
```

For a one-off session with completion already initialized:

```zsh
source <(nrea completions zsh)
```

### Fish

```fish
mkdir -p ~/.config/fish/completions
nrea completions fish > ~/.config/fish/completions/nrea.fish

# Or load for the current session:
nrea completions fish | source
```

### PowerShell

```powershell
# Load into the current session:
nrea completions powershell | Out-String | Invoke-Expression

# Persist for future sessions by adding the same line to your $PROFILE,
# or save the script and dot-source it from $PROFILE:
nrea completions powershell | Set-Content -Encoding utf8 "$HOME\nrea-completions.ps1"
. "$HOME\nrea-completions.ps1"
```

## Examples

```text
nrea completions bash
nrea completions zsh
nrea completions fish
nrea completions powershell
```

`nrea completions --help` lists the supported shells.

## Covered subcommands

Top level: `init`, `doctor`, `keygen`, `scan`, `plan`, `protect`, `harden`,
`assets`, `attest`, `verify`, `compare`, `benchmark`, `sbom`, `report`, `ai`,
`completions`.

- `assets`: `manifest`, `verify`, `keygen`, `encrypt`, `decrypt`, `rotate`
- `ai`: `scan`, `benchmark`, `compare`, `report`

## Exit codes

- `0`: success (including `completions`)
- `1`: policy or verification gate failed
- `2`: usage or IO error (including unknown completion shell)

## Honest limitations

- Completions cover subcommand names and long flags only. They do not complete
  file or directory paths, flag values (for example `--profile`, `--platform`,
  or `--format` choices), or environment variables.
- The only positional value completion provided is the shell name after
  `nrea completions` (`bash`, `zsh`, `fish`, `powershell`).
- Flag descriptions appear only in the fish script; bash, zsh, and PowerShell
  receive names without help text.
- The scripts are a snapshot of the `nrea` binary that generated them. After
  rebuilding the CLI with new subcommands or flags, regenerate and reinstall
  the script.
- Nested command-path detection in the generated scripts skips flag-shaped
  tokens but does not know which flags take values; a flag value that happens
  to equal a subcommand name is not expected in normal use.
- PowerShell completion uses `Register-ArgumentCompleter -Native` and requires
  a PowerShell version that supports native argument completers. Bash, zsh,
  and fish scripts target their common modern interactive shells; they are not
  tested against every shell version or plugin framework.
- Completion scripts are convenience output, not a stable API contract. The
  exact script text may change when the CLI command tree changes.
