# Incomplete real-world OSS scan root causes

This note records the 18 repositories that were incomplete in the committed
52/70 public OSS run, the scanner defects that caused those incompletes, and
the remaining fail-closed fixtures after the Stream E fixes.

Measurement of the updated 70-repo run is in
`benchmarks/results/real-world-oss-summary.md`. Completeness moved from
**52/70** to **64/70**. The six remaining incompletes are intentionally
malformed, truncated, empty, or non-format fixtures inside upstream test
trees. They stay incomplete because NREA fails closed rather than treating
unreadable inputs as clean.

## Original 18 incomplete repositories

| ID | Original incomplete reasons | Category |
|---|---|---|
| `godot` | `.zip` not inspected; empty `.pck`; 519 text `.out` files classified as native binaries | ZIP inspection gap; empty PCK fixture; `.out` misclassification |
| `godot-demo-projects` | `.zip` files not inspected | ZIP inspection gap |
| `gdevelop` | `.zip` files not inspected; later nested `.zip` members inside `zip.js.zip` | ZIP / nested-archive inspection gap |
| `love2d` | `.zip` not inspected | ZIP inspection gap |
| `electron-fiddle` | `.zip` files not inspected | ZIP inspection gap |
| `tauri` | `.zip` not inspected; later `.tar.gz` not inspected | ZIP / compressed-tar inspection gap |
| `keepassxc` | `.zip` not inspected | ZIP inspection gap |
| `drawio` | nested `externs.zip` and `sizeof-agent.jar` inside JARs not inspected | Nested-archive inspection gap |
| `notepad-plus-plus` | `.zip` files not inspected | ZIP inspection gap |
| `nextjs` | `.zip` files not inspected; later stub `zip.zip`, fake `ffmpeg.exe`, truncated `.wasm` fixtures | ZIP inspection gap plus malformed fixtures |
| `vite` | `unsafe.wasm` is not a WASM module; symlink skips listed | Non-WASM `.wasm` fixture |
| `webpack` | empty / truncated / overrunning `.wasm` test fixtures | Malformed WASM fixtures |
| `django` | `.zip` not inspected; later `.tgz` / `.tar.gz` / `.tar.bz2` not inspected | ZIP / compressed-tar inspection gap |
| `gh-cli` | `.zip` files not inspected; later invalid ZIP fixture and `.tgz` | ZIP / compressed-tar gap plus invalid ZIP fixture |
| `starship` | Git/Mercurial `.bundle` fixtures classified as Mach-O | `.bundle` misclassification |
| `gson` | `.zip` not inspected | ZIP inspection gap |
| `powershell` | `.zip` help-content archives not inspected | ZIP inspection gap |
| `git` | `.zip` files not inspected; later PAX tar headers and a huge-size PAX fixture | ZIP / PAX inspection gap plus oversized PAX fixture |

Symlink skips were listed on several trees. The walker does not follow
symlinks, which is intentional fail-closed traversal policy. Those skips did
not by themselves decide completeness.

## Defects fixed

- ZIP-family inspection, including `.whl`, for archives that the 2.0.0 OSS
  run skipped as unsupported.
- Nested `.zip` / `.jar` / `.whl` members, with a bounded nesting depth and
  the same size/ratio limits as top-level archives.
- gzip and bzip2 compressed tar archives (`.tar.gz`, `.tgz`, `.tar.bz2`).
- POSIX PAX extended/global headers and GNU long-name records in tar files.
- Text `.out` files that are not `a.out` and do not carry PE/ELF/Mach-O magic
  are no longer treated as native binaries. `a.out` still fails closed.
- Git (`# v2 git bundle` / `# v3 git bundle`) and Mercurial (`HG10`/`HG20`)
  `.bundle` files are no longer treated as Mach-O candidates.

## Remaining incomplete scans (6/70)

These fixtures are malformed or non-format inputs in the pinned upstream
trees. NREA reports them as incomplete instead of claiming a clean scan.

### `godot`

- `misc/dist/apple_embedded_xcode/data.pck` is a 0-byte placeholder, not a
  readable Godot PCK archive.

### `nextjs`

- `test/e2e/link-on-navigate-prop/public/zip.zip` is a 127-byte text stub
  (`// This is a stub file to simulate a download`), not a ZIP archive.
- `turbopack/.../ffmpeg-installer/ffmpeg.exe` contains the ASCII text
  `TOTALLY A BINARY`, not a PE image.
- `turbopack/.../dep/dist/asset.wasm` and `asset-cjs.wasm` are 4-byte
  truncated `\0asm` headers.

### `vite`

- `playground/fs-serve/root/unsafe.wasm` contains `KEY=unsafe\n`, not a
  WebAssembly module. The playground uses that name for an unsafe static
  file fixture.

### `webpack`

- `test/configCases/cache-filesystem/dependencies/bar19.wasm` is empty
  (truncated header).
- `test/configCases/errors/module-parse-error/broken.wasm` and
  `test/configCases/errors/sync-wasm-generate-error/broken.wasm` are
  intentionally truncated modules whose section length extends beyond the
  file. Webpack uses them as parse-error fixtures.

### `gh-cli`

- `pkg/cmd/attestation/test/data/github_release_artifact_invalid.zip` is an
  intentionally invalid ZIP: the file starts with `adPK` rather than a ZIP
  local-file header, and the central directory is unreadable.

### `git`

- `t/t5000/huge-and-future.tar` is a 2,048-byte PAX fixture whose extended
  header declares `size=68719476737` for entry `huge`. After applying that
  PAX size, the entry extends beyond the archive bounds, so inspection fails
  closed.

## Reproduce

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/real-world-oss/run.py --nrea ./target/release/nrea
```
