# NREA CLI reference

`nrea` is the local command-line interface for NREA. It runs offline and
prints a shell completion script on demand. No external crates, network calls,
or telemetry are involved.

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
