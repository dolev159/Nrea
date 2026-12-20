# NREA CLI reference

`nrea` is the local command-line interface for NREA. It runs offline and
prints a shell completion script on demand. No external crates, network calls,
or telemetry are involved.

Global flags: `--config PATH`, `--no-config`, and `--color auto|always|never`.
`NO_COLOR` disables color in `auto` mode.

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

## Project config file (`nrea.config.json`)

The CLI accepts an optional JSON project config file, either explicitly with
the global `--config <PATH>` flag or auto-discovered as `./nrea.config.json`
in the current working directory when `--config` is omitted. Auto-discovery
checks only the current directory (it does not walk parent directories).

```json
{
  "schema_version": "1.0",
  "profile": "standard",
  "policy": "nrea.policy.json",
  "fail_on": "high"
}
```

| Field | Required | Meaning |
| --- | --- | --- |
| `schema_version` | yes | Must be `"1.0"`. |
| `profile` | no | Default profile for commands that accept `--profile` (`audit`, `standard`, `hardened`) and the default profile for `nrea plan` when `--policy` is omitted. It is **not** used by policy-file-only commands (`verify`, `compare`, `benchmark`, `sbom`, `ai benchmark`, `ai compare`), which use `policy` or their built-in `standard` default. `custom` is rejected here; use a policy file instead. |
| `policy` | no | Default policy JSON path for commands that accept `--policy <FILE>` (including `verify`, `compare`, `benchmark`, `sbom`, `ai benchmark`, `ai compare`); a relative path is resolved relative to the config file's directory, not the current working directory. |
| `fail_on` | no | Default severity gate for `nrea scan` and `nrea ai scan` when `--fail-on` is omitted (`info`, `low`, `medium`, `high`, `critical`). |

Use the global `--no-config` flag to ignore an auto-discovered
`./nrea.config.json` (it conflicts with explicit `--config`, which is a usage
error). Precedence is always: explicit CLI flag > config value > built-in default.
For policy selection, an explicit `--policy <FILE>` wins over config `policy`,
which wins over explicit `--profile`, which wins over config `profile`, which
falls back to `standard`. The config applies to `scan`, `plan`, `protect`,
`harden`, `assets manifest`, `attest`, `verify`, `compare`, `benchmark`,
`sbom`, and `ai scan` / `ai benchmark` / `ai compare`; other commands (for
example `init`, `doctor`, `report`, `completions`, and asset encryption/key
commands) do not read it. `nrea init` is unaffected by config values.

Config files are validated fail-closed before use: the file must be a regular
UTF-8 file (symlinks/reparse points on any existing path component are rejected; metadata is
checked before opening and re-checked on the opened handle) of at most 65,536 bytes, JSON must parse without duplicate object keys, `schema_version` must
match, unknown fields are rejected, `profile` and `fail_on` must be exact
lowercase schema values (no surrounding whitespace), optional fields must not
be JSON `null`, and `policy` must not be empty. An explicit `--config` path is
validated for **every** command (including `init`, `doctor`, `report`,
`completions` and asset crypto commands): a missing or invalid explicit path
exits `2` without running the command. An auto-discovered `nrea.config.json` is
only read by config-using commands, so commands that do not use config remain
usable even if a local config file is invalid. An unreadable referenced policy
exits `2` when used. The JSON Schema is
[`schemas/config.schema.json`](../schemas/config.schema.json).

**Trust boundary (CI guidance):** an auto-discovered `nrea.config.json` and any
policy file it references are trusted project input. In a CI or shared
checkout where contributors can modify files, a committed config can weaken
default gates (`profile`, `policy`, `fail_on`). Pass explicit
`--fail-on`/`--profile`/`--policy` flags, or a `--config` path from a trusted
location, or `--no-config` alone to disable auto-discovery (`--config` and
`--no-config` cannot be combined), and protect `nrea.config.json`/policy files
as base-branch files. CLI flags always override config values.

Policy files (`nrea.policy.json` or `--policy <FILE>`) are validated fail-closed
as well: they must be regular files (symlinks/reparse points on any existing path
component are rejected; metadata is re-checked on the opened handle), valid
UTF-8 JSON without duplicate object keys (invalid UTF-8 and duplicate keys are
rejected, not replaced/last-wins),
top-level `schema_version`, `name`, and `profile` are required (omitted nested
sections take defaults from the declared `profile`: `audit`/`standard`/`hardened`;
`custom` uses standard defaults; partial sections merge missing fields from the
declared profile defaults; explicit `null` sections are rejected),
`schema_version` must be `1.0`, limits must be
in range (`max_total_bytes` up to 1099511627776, `max_file_read_bytes` up to
1073741824), `protect.metadata_prefix` must be `nrea-`,
`protect.private_dir_suffix` must be a plain directory-name suffix (no control
characters, separators, `..`, Windows-invalid characters, or trailing dot/space),
and unknown fields at the top level or inside `limits`, `scan`, `protect`,
`assets`, `architecture`, or `verification` are rejected instead of silently
ignored. The policy JSON Schema is
[`schemas/policy.schema.json`](../schemas/policy.schema.json) and mirrors these
loader constraints for field names, ranges, and suffix restrictions; JSON Schema
cannot distinguish integer literals from zero-fraction floats, so the CLI loader
additionally rejects fractional numbers for integer fields.
Signing keys, trusted public keys, manifests, signatures, provenance files, asset
manifests/signatures/keys, keyring directories, and encrypted asset envelopes/stream headers follow
the same strict local-file rules: regular files/directories only, all existing path components must
be free of symlinks/reparse points, JSON must be valid UTF-8 without duplicate keys, and metadata is
re-checked on the opened handle.

```text
nrea --config ./configs/nrea.config.json scan dist/
nrea scan dist/ --config ./configs/nrea.config.json --profile hardened --fail-on medium
```

## Incremental scan baselines (`nrea scan --baseline`)

For CI adoption on an existing release, `nrea scan` accepts an optional
`--baseline <REPORT.json>` pointing at a previous `nrea scan --json` report:

```text
nrea scan dist/ --json baseline.json
nrea scan dist/ --baseline baseline.json --json current.json --fail-on high
```

Findings are matched by their stable `id` (`<rule-id>:<path>`, or the richer
id emitted by archive/external adapters). Each baseline occurrence suppresses
at most one current finding with the same id; findings absent from the baseline
remain in the report and gate the exit code as usual. The JSON/SARIF/HTML
outputs contain only the remaining (new) findings, the summary is recomputed
from them, assets are preserved, and capability details that report finding
counts are updated or annotated to show the remaining and suppressed counts
(`exposure-scan`, `native-binary-metadata`, and `external-gitleaks` update
their embedded counts; other finding-count capabilities get an appended
baseline note); a completeness note records how many findings were suppressed
and the baseline report's basename (never an absolute path).

The same `--baseline <REPORT.json>` option is accepted by `nrea ai scan`. It
suppresses matching findings in the AI Shield report, recomputes the summary
counts and policy recommendations, and records the suppressed count in
`limitations`; the logic-marker totals/exposed fields from the tasks file are
left unchanged because marker evaluation is independent of findings. If all
findings are suppressed but logic markers remain exposed, the recommendation
states the remaining marker exposure instead of claiming no exposure matched.
With `--html`, the dashboard scan is filtered with the same baseline.

The baseline file must be valid UTF-8 JSON matching the current scan report schema
(`schema_version` `1.0`), is read with the same bounded JSON loader (64 MiB),
and an unsupported schema or missing file exits `2` without writing outputs.
A baseline only suppresses findings that were already present in that report;
it does not change scan rules or protection behavior. Matching is by finding
id (rule + path, or an adapter-specific id), so a changed value that still
triggers the same rule in the same file remains suppressed until the baseline
is refreshed. Treat a committed baseline like config/policy files: it is
trusted input that can hide known findings, so in CI keep it on a trusted
branch or pass an explicit path you control and refresh it after reviewing
artifact changes. The optional GitHub Action `baseline` input and pre-commit
`--baseline`/`NREA_PRECOMMIT_BASELINE` option forward this flag.

## Reading `nrea verify` output (development checkout)

Use `nrea verify ./staged --public-key ./public.json --require-signature` with a public
key obtained independently of the release. The signature label describes the **manifest**, not
whether the installed files match it. A trusted signature can appear beside `FAILED`.

| Signature | Next step |
|---|---|
| `valid, trusted` | Check overall success, including file verification and any required provenance. |
| `valid, publisher not trusted` | Supply an independently trusted public key. The embedded key alone does not identify the publisher. |
| `none` | The manifest is unsigned. For authentication, request the signed release. |
| `not checked` | Check the manifest diagnostics. Verify the staged output directory containing `nrea-manifest.json`. |
| `INVALID` | Stop. Check the release, signature and expected signer before retrying. |

For automation, use the exit status and `--json` report rather than parsing the summary.
Require `ok` and `signature_trusted` to be true for publisher-authenticated files.

## Provenance attestation (`nrea attest`, `verify --provenance`)

```text
nrea attest <DIR> --sign-key <KEY.json> [--json <OUT.json>]
nrea verify <DIR> --public-key <PUB.json> --provenance [--provenance-json <OUT.json>]
```

`nrea attest` reads `nrea-manifest.json` from a prepared release, builds a signed local
in-toto Statement v1 / SLSA-style provenance envelope bound to the manifest bytes, and writes
`nrea-provenance.json` (plus an optional copy with `--json`). `nrea verify` reports provenance
status when present; `--provenance` requires a trusted `--public-key` and makes a missing, invalid
or embedded-key-only (untrusted) provenance envelope fail the exit code (`provenance_invalid` /
`provenance_untrusted`), and `--provenance-json` writes the verification result. Without `--provenance`, a missing or
invalid provenance envelope is reported in output but does not by itself fail `verify`. Both
`attest` and `verify` require manifest schema_version `1.0`, algorithm `sha256`, safe canonical
relative paths (no interior `.`/empty segments, trailing slash or backslash aliases), no duplicate
`manifest.files` paths, and consistent `file_count`/`total_bytes` totals without `u64` overflow.
`verify` reports violations as `manifest_invalid` issues; `attest` exits `2` with an error before
signing and writes no provenance file. In development, each entry must also have a 64-character
lowercase hexadecimal SHA-256 digest. `attest` binds manifest bytes; it does not rehash the release
files. Run `verify` with a trusted key for that check. See
[`docs/provenance.md`](provenance.md) for the envelope format and trust model.

## Examples

```text
nrea completions bash
nrea completions zsh
nrea completions fish
nrea completions powershell
```

`nrea completions --help` lists the supported shells.

## Covered subcommands

Top level: `init`, `doctor`, `keygen`, `scan`, `plan`, `protect`, `vm`, `harden`,
`assets`, `attest`, `verify`, `compare`, `benchmark`, `sbom`, `report`, `ai`,
`completions`.

- `protect --vm`: virtualize `.nrea`, `// nrea-vm` JavaScript, and supported `.wasm` logic into signed `.nreavm` modules. Requires `--sign-key`. Also strips ELF/PE/Mach-O debug metadata where safe and writes a signed native integrity manifest. This is not native lifting.
- `scan --format json|sarif|html` with `--output PATH` (required for SARIF and HTML). Legacy `--json`, `--sarif`, and `--html` remain supported.
- `protect --format json|sarif|html` with `--format-output PATH` (required for SARIF and HTML). Dry-run formats use the predicted remaining findings.
- `--dry-run` is available on modifying operations including `init`, `keygen`, `protect`, `harden`, `attest`, `vm compile`, and `assets keygen`. Dry-run plans the work and writes no release outputs.
- Starter configs for indie games, web apps, desktop apps, Android apps, OSS release pipelines, and CI live in [`templates/`](../templates/).
- `vm`: `compile`, `run`, `eval`, `inspect`
- `assets`: `manifest`, `verify`, `keygen`, `encrypt`, `decrypt`, `rotate`
- `ai`: `scan`, `benchmark`, `compare`, `report` — `nrea ai scan` is a deterministic exposure oracle and does not run an LLM.

## Exit codes

- `0`: success (including `completions`)
- `1`: policy or verification gate failed
- `2`: usage or IO error (including unknown completion shell)
- `3`: incomplete scan under strict completeness (`nrea scan --fail-on-incomplete`, config
  `"fail_on_incomplete": true`, policy `verification.fail_on_incomplete`, or the `hardened`
  profile; `nrea protect` accepts the same flag, config and policy field). Takes precedence over `1`.
  Strict mode can only be turned on: a `false` config value does not override a policy or profile
  that requires it.

## Strict completeness (`--fail-on-incomplete`)

A scan is incomplete when any input was not fully inspected: a walk limit was hit (files, depth,
total bytes, directory entries), an entry could not be stat'ed or read (permission errors, files
removed or locked mid-walk), a text-like file was larger than `max_file_read_bytes` or failed to
read, or an archive/native/WebAssembly inspector stopped early. The reasons are listed in the JSON
report under `completeness.skipped`, on stderr as `[incomplete]` lines, in SARIF as
`executionSuccessful: false`, and in the HTML report's completeness section.

Without strict mode the exit code is unchanged from earlier releases (a warning is printed and the
severity gate decides `0` or `1`), so existing pipelines keep working. With strict mode an
incomplete result exits `3` and can never be read as a verified clean release. Symlinks, reparse
points and excluded directories are listed as skipped but do not by themselves make a scan
incomplete, because NREA never follows them by design.

Since 1.0.1-dev, a text-like file larger than `max_file_read_bytes` (default 1 MiB) and an
unreadable entry mark the scan incomplete. Earlier versions skipped their content silently and
still reported the scan as complete.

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
