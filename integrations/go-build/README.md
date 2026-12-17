# Go release metadata gate (experimental)

Check your own newly built Go executable **before signing and publication**. This is a standalone Go adapter, not an `nrea` subcommand. It reads the standard library's `debug/buildinfo` data without launching the target. No module names, revisions, command-line values or filesystem paths are printed. JSON includes the binary SHA-256 for matching a private build record.

From the repository root on Linux, with a current Go toolchain:

```sh
work=$(mktemp -d)
(cd integrations/go-build && go build -trimpath -o "$work/check-go" .)
(cd fixtures/go-build-demo && go build -trimpath -o "$work/quote" .)
"$work/check-go" "$work/quote"
```

Run the built checker directly in CI; `go run` can mask the child's exit status.

| Exit | Meaning | Action |
|---|---|---|
| 0 | `pass`: trimpath recorded, no dirty stamp or local dependency replacement detected | Continue separate signing and integrity checks. |
| 1 | `review`: `trimpath_not_recorded`, `dirty_checkout`, or `local_dependency_replacement` | Rebuild with `-trimpath` from a clean checkout. Review and pin replacements before release. |
| 2 | `error`: usage, I/O or unavailable/ambiguous build metadata | Do not treat as a pass. Check toolchain support, file type and size. |

A VCS stamp can help trace a release. Its presence alone does not fail the gate. `dirty_checkout_recorded: false` is not proof of cleanliness when a stamp is absent. A replacement with no version or `(devel)` is treated as local. `build_arguments_recorded` indicates selected compiler, assembler, linker or cgo flags have recorded values, not that they contain secrets. Never inject secrets through build flags. Module paths can remain public even with `-trimpath`.

**Trust boundary:** supply stable, first-party CI outputs in trusted directories only. The final path must be a regular non-symlink file up to 512 MiB. This is not a sandbox for hostile binaries, a memory guarantee for the Go parser, protection against concurrent writes or a check of provenance authenticity. Build info can be absent, forged or incomplete. No binary rewriting, dependency safety or secrecy claim.

## Reproduce

Run `go test -count=1 ./...` and `go vet ./...` in this module. Tests include an offline two-module build with a local replacement. Run `python scripts/go-build-check.py` from the repository root on Linux amd64. The script compiles only the bundled fixture and checker, disables module network access, and uses temporary directories. It compares default, stripped, trimmed and combined settings with cgo and VCS stamping off in every variant. Hold the compiler fixed; compare the two roots within each variant. Untrimmed hashes vary across runs by design.

[MEASURED replay](../../benchmarks/raw/go-build-demo/replay.json): all trimmed pairs matched and lacked the exact checkout `main.go` marker. Stripping alone left that marker. Linux vectors include boundary and invalid inputs. Windows amd64 and macOS arm64 are cross-build and metadata results only. Runtime there, performance and AI reconstruction are NOT MEASURED.
