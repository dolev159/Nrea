# NREA Protection Audit — Code-Level Review of Release Protection and Executable Hardening

Date: 2026-12-16 (UTC). Branch: `feat/executable-protection` (working tree, uncommitted at audit time).
Scope: `crates/nrea-protect/src/pipeline.rs`, `crates/nrea-harden/src/harden.rs`,
`crates/nrea-scan/src/scan.rs`, `crates/nrea-integrity/src/manifest.rs`, the `nrea harden` CLI wiring
and JavaScript wrappers, and the .NET / Unity / JavaScript integrations under `integrations/`.
Method: static code reading plus the committed benchmark evidence in `benchmarks/raw/` and
`docs/benchmark-results.md`. This is an internal code audit, not an independent penetration test.

---

## 1. Three distinct layers (do not conflate them)

NREA performs three different jobs. Calling all of them "protection" hides what actually changes on
disk.

| Layer | Mechanism | What it changes | What it proves / protects |
|---|---|---|---|
| **A. Release-exposure reduction** | `nrea scan` + `nrea protect` | Copies a release to a staging directory, removes or archives non-runtime files (source files, PDBs, source maps, dev configs, internal docs, metadata, policy-classified sensitive assets). | Reduces accidental disclosure of material that is not needed at runtime. Does **not** change runtime logic. |
| **B. Integrity / authenticity** | `nrea protect` manifest + Ed25519 signature; `nrea attest`; `nrea verify`; app-side verifiers | Adds `nrea-manifest.json` (deterministic SHA-256 of every non-metadata file) and optionally `nrea-manifest.sig.json`; optionally a signed in-toto/SLSA-style provenance statement. | Detects modification, deletion, or addition of files **at rest** and proves authenticity when the verifier supplies a trusted public key. Does not prevent runtime patching, hooking, or memory modification. |
| **C. Executable-code protection** | `nrea harden` (new, uncommitted on this branch) | Transforms actual runtime code in a staged copy: JavaScript minification/mangling (`js-terser`), JavaScript obfuscation (`js-obfuscator`), .NET metadata/string obfuscation (`dotnet-obfuscar`). Writes a manifest, archives Obfuscar mappings privately, requires the external tool to be installed. | Increases the cost of reading/understanding shipped executable code. Still not an absolute boundary: behavior remains observable and code remains recoverable by a determined analyst. |

### Explicit statement: before `nrea harden`, protected runtime binaries were byte-identical

`nrea protect` copies runtime files; it does not rewrite them. Committed v0.1.0/v0.2.0 benchmark
evidence confirms this:

- `docs/benchmark-results.md` (nrea 0.2.0, 2026-12-16): "Protected artifacts contain byte-identical
  runtime files for the tested executables (the .NET exe/dll, JS `app.js`, and both entire Unity
  players are copied, not rewritten), so no runtime overhead is expected."
- `benchmarks/raw/javascript-demo/compare.json`: `changed_files: []`; `app.js` is 318 bytes with the
  same SHA-256 `930c80440f2d09a08cb76915a4a06efb46f65083c4c45a071154331706c41bea` in
  `scan-baseline.json` and `scan-protected.json`.
- `benchmarks/raw/dotnet-demo/compare.json`: `changed_files: []`; `Nrea.Demo.dll` (12,288 bytes,
  SHA-256 `ea14872a4fa5b419b7581bf1c9e01a6137833b48a125a673beb5b2ade25c8b19`) and `Nrea.Demo.exe`
  (162,304 bytes, SHA-256 `33880b367b51fdcffd1e98786ff343a3b61d38b6694098f0d2fa1226e560d829`) are
  identical before and after protection.
- `benchmarks/raw/unity-demo/compare.json` (Unity 6000.7.0f1): 165 → 165 files, 95,943,354 →
  95,943,354 bytes, `bytes_delta: 0`, `changed_files: []`; `NreaUnityDemo.exe` and
  `UnityPlayer.dll` hashes are identical before/after. `benchmarks/raw/unity-demo-6000.6/compare.json`
  (Unity 6000.6.11f1): 153 → 153 files, 96,289,672 → 96,289,672 bytes, `bytes_delta: 0`.
- `benchmarks/raw/generic-release/compare.json`: `changed_files: []` (no executable runtime; the
  remaining `bin/demo-app.txt` launcher is untouched).

Therefore file removal/archiving in `nrea protect` must **never** be presented as protection of
executable logic. It removes accidental exposure; the executable itself is unchanged. Executable
transformation only begins with `nrea harden` (and with build-level hardening such as compiler flags,
.NET trimming/AOT, or Unity IL2CPP, which are not yet automated by the NREA CLI).

The v0.2.0 AI Shield LLM benchmark measured **presence classification** of exposed items, not
functional reconstruction: baseline recovered 22/22 requested items in every run; protected output
recovered 5/5 residual runtime items and 0/17 removed sensitive items (19/22 correct classifications
per run; three reported failures). That result shows exposure reduction, not executable protection.

---

## 2. Code-level audit of the existing pipeline

### 2.1 `nrea scan` (`crates/nrea-scan/src/scan.rs`)

`scan_directory` walks the artifact with policy limits (`max_depth`, `max_files`, `max_total_bytes`,
`max_file_read_bytes`), computes SHA-256 per file, classifies assets, and emits findings:

| Rule | Trigger (code) | Severity | Notes |
|---|---|---|---|
| `NREA-SRC-001` | Source extension in `scan.deny_source_extensions` or `deny_source_globs` | High | `.cs/.c/.cpp/.h/.rs/...`; JS under `**/src/**` |
| `NREA-DBG-001` | Debug symbol extension/glob (`.pdb`, `.debug`, `.sym`, `.dbg`, `*.dSYM/**`) | Medium | File-level detection only |
| `NREA-MAP-001` | `.map` file whose content parses as JSON with `sources`, `mappings`, or `sections` | High if `sourcesContent` has entries, else Medium | Non-JSON `.map` files (e.g., Mono `settings.map`) are deliberately not flagged |
| `NREA-MAP-002` | `.js/.mjs/.cjs/.css` file containing a `sourceMappingURL=data:` comment (inline map) | High if the decoded map has `sourcesContent`, else Medium | Bounded read; base64 decoded in memory only |
| `NREA-DBG-002` | Shipped debug posture: `get-task-allow` true in `.entitlements`/`.plist`, `android:debuggable="true"` in a text `AndroidManifest.xml`, `--inspect` in a shipped `package.json`/`.npmrc`/`.env`, `remote-debugging-port` in shipped code | High (entitlement, Android), Medium (Node, Chromium) | Skips `node_modules/`, `.md`, `.txt`; binary plists and binary AXML are not decoded. Needs a rebuild, so `protect` reports but does not change it |
| `NREA-CFG-001` | Dev config globs or filename ending `.env` | High | Includes `appsettings.Development.json`, `config/dev.json`, `.env*`, `*.dev.json` |
| `NREA-DOC-001` | Internal doc globs (`docs/dev-notes.md`, `*-internal.md`, `internal/**`, ...) | Medium | Pattern-based |
| `NREA-META-001` | Editor/OS/packaging metadata globs (`.DS_Store`, `Thumbs.db`, `.user`, `.suo`, `.snk`, `.nupkg`, `.gitignore`) | Low | Pattern-based |
| `NREA-ASSET-001` | File matches `assets.sensitive_globs` (default `*private*`, `*secret*`, `*proprietary*`, `*.secret.dat`) | Medium | Classification only; policy-driven |
| `NREA-SEC-001..005` | Text-like files (bounded read) matching private key, cloud key, SCM token, secret assignment, JWT regexes | Critical/High | Pattern-based; evidence redacts the match but reveals the first 3 characters (`redact()` at `scan.rs:27-35`) |
| `NREA-ARCH-001` | Text-like file contains an architecture keyword (`isPremium`, `isEntitled`, `checkLicense`, `licenseKey`, `clientSecret`, `entitlement`) | Low | Advisory only; recommends server-side logic |
| `NREA-INT-001` | `check_manifest` is true and `nrea-manifest.json` is absent at root | Low | Missing-manifest advisory |

External adapters (`nrea-scan::external`) are gated by `policy.scan.secret_scan` (line 389):
gitleaks (redacted findings), syft (strict CycloneDX JSON validation with bounded component-count/spec
summary in capability detail and optional `external_sbom` report field; SBOM not embedded; invalid
output => `unknown`), and version checks for osv-scanner/trivy/cosign. Missing/skipped/failed tools are reported as `unknown`/`skipped`, never clean. The scan report's
capability list explicitly states `binary-rewriting` is `unsupported`: "NREA does not rewrite native
binaries or add packers. Use compiler/linker hardening and platform release settings."

What scan is **not**: scanning does not change files and does not protect executable logic. It is
pattern/heuristic-based; text content checks only run on extensions in `TEXT_EXTENSIONS` (plus `.env`
variants), so secrets or markers in compiled/binary files (`.dll`, `.exe`, `.node`, images, etc.) are
not content-scanned by the built-in rules. `policy.scan.ignore_globs` can suppress findings (count is
recorded in completeness notes).

### 2.2 `nrea protect` (`crates/nrea-protect/src/pipeline.rs`)

Flow:

1. Validates policy, canonicalizes source, checks output/private directory boundaries, refuses
   output inside/containing source, refuses private archive inside public output or source.
2. Runs `scan_directory(root, policy)` to obtain the baseline findings.
3. `plan_actions()` maps findings to actions (only if the corresponding policy flag is enabled) and
   also walks the tree for `protect.remove_prohibited_globs` (applied even when no finding matched).
4. Requires a signing key when `policy.protect.sign_manifest` is true; refuses `--sign-key` without
   `write_manifest`. Resolves key material before any writes.
5. Dry-run returns a report with predicted after-findings and zero output/archive writes (optional external scanner adapters may still use OS temp files).
6. Non-dry-run validates the walk is not truncated, prepares an empty output directory (and private
   archive directory if any archive action exists), then copies every walked file except root
   `nrea-*` metadata files:
   - `remove` actions are skipped (not copied) from public output;
   - `archive` actions are copied to the private archive directory and not to public output;
   - all other files are copied unchanged.
7. If `write_manifest`, builds a deterministic SHA-256 manifest over the staged output (excluding
   root `nrea-*` metadata), writes `nrea-manifest.json`, and if signing was requested signs the
   canonical manifest bytes with Ed25519 and writes `nrea-manifest.sig.json`.
8. Re-scans the staged output for the real after-summary, notes unresolved medium+ findings, and
   writes `nrea-actions.json`.

Actions in `protect` — exactly what each changes and what it does **not** protect:

| Action (`action_for_finding`) | Trigger | Exactly what changes | What it does NOT protect |
|---|---|---|---|
| `remove` for `NREA-SRC-001` | Source file extension/glob, `policy.protect.remove_source_files` | Source file is omitted from the staged public output. Original source artifact is untouched. | Does not change runtime code; does not remove source from an already-shipped binary; does not prevent decompilation of runtime code. |
| `archive` for `NREA-DBG-001` | Debug symbol file/glob, `archive_debug_symbols` | Symbol file is copied to sibling private archive dir and omitted from public output. | Does not strip symbols embedded in a binary; does not rewrite the executable; private archive must be kept private separately. |
| `archive` for `NREA-MAP-001` | JSON source map, `archive_source_maps` | `.map` file is moved to private archive, omitted from public output. | Does not remove a `//# sourceMappingURL=` comment pointing at an external map; inline maps are handled by `NREA-MAP-002`. |
| `strip_inline_map` for `NREA-MAP-002` | Inline `data:` source map, `archive_source_maps` | The comment holding the inline map is removed from the staged copy; the unmodified file goes to the private archive; the manifest covers the stripped file. | Only the last `sourceMappingURL=data:` comment in a UTF-8 file is removed; if it cannot be located exactly the file is copied unchanged and the action is `skipped`. Runtime code is not touched. |
| `remove` for `NREA-CFG-001` | Dev config glob / `.env`, `remove_dev_configs` | Config file omitted from staged output. | Does not scrub secrets embedded in production config or runtime code; does not rotate leaked credentials. |
| `remove` for `NREA-DOC-001` | Internal doc glob, `remove_internal_docs` | Internal doc omitted from staged output. | Does not rewrite docs packaged inside binaries/assets. |
| `remove` for `NREA-META-001` | Metadata glob, `remove_sensitive_metadata` | Metadata file omitted from staged output. | Does not clean metadata embedded inside binaries/assets (e.g., PE version info, source paths in PDBs already embedded). |
| `archive` for `NREA-ASSET-001` | Asset matches `assets.sensitive_globs`, `archive_sensitive_assets` | Asset copied to private archive and omitted from public output. | Does not encrypt/transform runtime data; does not guarantee the app still runs without the asset (the action detail explicitly warns to verify); encryption on a client is not an absolute boundary. |
| `remove` for `remove_prohibited_globs` | File matches policy globs (default Hardened: `**/*.pdb`, `**/*.map`, `**/src/**`) | Matching file omitted from staged output (even without a finding). | Same limits as above; glob-based, may remove needed runtime `.map`/config files if policy is misconfigured. |
| `write_manifest` | `policy.protect.write_manifest` | Writes `nrea-manifest.json` over staged output (sorted, canonical JSON; SHA-256 + size per non-metadata file; excludes root `nrea-*` metadata). | Not protection of code; detects later at-rest modification only. Root `nrea-*` files are intentionally excluded from the manifest. |
| `sign_manifest` | `policy.protect.sign_manifest` or `--sign-key` | Signs canonical manifest bytes with Ed25519; writes `nrea-manifest.sig.json` containing public key, manifest SHA-256, signature. | Proves authenticity only if verifier supplies a trusted public key; if no trusted key is supplied, signature is valid against the embedded key but untrusted; does not stop a client from being patched/hooked at runtime. |

Safety properties confirmed in code: source is never modified; output must be empty; output cannot
overlap source; private archive must be outside output/source; paths are validated with `validate_rel`;
copies use `copy_file_within`/`ensure_within`; existing root `nrea-*` metadata in the source is not
copied (regenerated). Dry-run creates no output/archive directories/files (optional external adapters may use OS temp files).

### 2.3 `nrea-integrity` manifest and verification (`crates/nrea-integrity/src/manifest.rs`)

- `build_manifest` walks the root with policy limits, rejects truncated walks, excludes root-level
  metadata matching the fixed prefix `nrea-`, records size + SHA-256, sorts by path.
- `canonical_manifest_bytes` sorts files, recomputes `file_count`/`total_bytes`, and serializes
  pretty JSON with a trailing newline. Signing and writing use the same canonical bytes.
- Ed25519 key generation uses `OsRng`; private keys are stored as JSON hex (file permission hardening
  is a residual gap on Unix; see findings).
- `verify_directory` checks manifest presence/schema/algorithm, compares every listed file's size and
  SHA-256, flags missing/modified/unexpected files, parses the signature envelope, compares the
  trusted public key if supplied, and verifies Ed25519. `signature_ok` and `signature_trusted` are
  distinguished; supplying a malformed trusted key fails closed.
- What it proves: files at rest match the signed manifest, and (with a trusted key) the manifest was
  signed by the holder of that key. What it does not prove: the build environment was honest, the
  running process is unmodified, the player/user is trustworthy, or that the client-side check is
  not bypassable. Manifest verification is also subject to walk truncation behavior (finding F2).

### 2.4 Integrations

- **.NET (`integrations/dotnet/`)**: `Nrea.targets` runs `nrea scan` after build (opt-in) and an
  explicit `NreaVerify` target. `NreaVerifier.cs` is a dependency-free app-side verifier: manifest
  schema/path validation, SHA-256/size checks, unexpected-file detection, signature envelope parsing.
  .NET 8/10 has no built-in Ed25519 API, so authenticity requires the caller to pass a trusted key
  **and** an Ed25519 callback; without a callback it fails closed for a trusted key
  (`signature_unverifiable`) and records integrity-only status otherwise. It does not transform
  assemblies or set build hardening properties; `fixtures/dotnet-demo/Nrea.Demo.csproj` is
  framework-dependent with `DebugType=portable` and `DebugSymbols=true` on purpose (to exercise
  protection).
- **Unity (`integrations/unity/`)**: `NreaBuildHook` (an `IPostprocessBuildWithReport`) writes
  `nrea-build-metadata.json` (Unity version, target platform, build options, development flag,
  scripting backend, output path/size/duration) and optionally runs `nrea scan` after a successful
  build; scan failures are logged as warnings and do not fail the build. `NreaWindow` invokes the
  external CLI for scan/protect/verify/report. The package does not configure Unity build hardening
  (stripping level, `Strip Engine Code`, `link.xml`, IL2CPP). The verified fixture builds used
  `Mono2x` and `BuildOptions.None` on Unity 6000.7.0f1 and 6000.6.11f1; no build-level code
  transformation occurs in the integration.
- **JavaScript (`integrations/javascript/`)**: `scan-release.mjs` wraps `nrea scan` and enforces a
  severity threshold; `verify-manifest.mjs` is a dependency-free Node verifier (SHA-256 + Ed25519 via
  `node:crypto`, trusted public key check, path traversal validation, metadata exclusion). Neither
  transforms code. Finding F4 is resolved: JS/Java/Python/.NET verifiers now canonicalize manifest
  bytes identically to the Rust verifier (`docs/sdk-verifiers.md`).

### 2.5 `nrea harden` (`crates/nrea-harden/src/harden.rs`, `crates/nrea-cli/src/main.rs`)

Command shape:

```
nrea harden <dir> --output <staged> --adapter js-terser|js-obfuscator|dotnet-obfuscar \
  --target <rel-file> [--target ...] [--dry-run] [--profile <p>] [--policy <file>] \
  [--tool-dir <dir>] [--mapping-dir <dir>] [--sign-key <key>] [--json <out>]
```

How it differs from `protect`:

- `protect` plans actions from scan findings and removes/archives non-runtime files; `harden`
  requires explicit `--target` relative file paths and **rewrites those runtime files** in the staged
  copy using an external adapter. It does not apply `protect`'s removal/archive policy actions
  (source files, PDBs, dev configs, sensitive assets, prohibited globs remain in the hardened output
  unless separately protected; only root `nrea-*` metadata is skipped during copy).
- `harden` copies the source tree to a new/empty output directory, transforms targets in place in
  the staged copy, then writes `nrea-manifest.json` over the hardened output when
  `policy.protect.write_manifest` is true (the `audit` profile disables it); it signs only if
  `--sign-key` is provided and fails closed when the policy requires a signed manifest and no key is
  supplied.
- Adapters:
  - `js-terser` (Terser 5.51.4 pinned in `tools/js-hardening/package.json`): wrapper runs
    `minify` with `compress: { passes: 2 }`, `mangle: { toplevel: true }`, `module: true`,
    `format: { comments: false }`. Removes comments/whitespace, folds/removes code, mangles
    top-level identifiers. No debugger traps or analyzer-disruption options.
  - `js-obfuscator` (javascript-obfuscator 5.12.0 pinned): wrapper uses compact output,
    control-flow flattening (threshold 0.5), hexadecimal identifier names, numbers-to-expressions,
    string array with base64 encoding/rotate/shuffle (threshold 0.75), string splitting (chunk 5),
    object-key transformation, `renameGlobals: false`, fixed `seed: 20261216`. It explicitly
    disables `debugProtection`, `selfDefending`, `deadCodeInjection`, and `disableConsoleOutput`.
  - `dotnet-obfuscar` (Obfuscar.GlobalTool 3.0.2 per error hint): generates an XML config with
    absolute `InPath`/`OutPath` and `<Var>` settings `KeepPublicApi=false`, `HidePrivateApi=true`,
    `RenameProperties=true`, `RenameFields=true`, `RenameEvents=true`, `HideStrings=true`,
    `OptimizeMethods=true`, `SuppressIldasm=true`, and one `<Module>` per target. Runs Obfuscar on
    one target at a time in a temp work directory, copies the obfuscated assembly back, and archives
    `Mapping.txt` in the private mapping directory (default sibling `<output>-private`), never in
    public output.
- Explicit tool setup and failure behavior: `find_adapter_tool()` runs **before** dry-run, scanning,
  or directory creation. JS adapters require `node` on `PATH`, `--tool-dir` or
  `NREA_JS_HARDENING_DIR`, and the wrapper script (`nrea-js-terser.mjs` / `nrea-js-obfuscator.mjs`)
  plus installed `node_modules`. The .NET adapter looks for `obfuscar.console.exe` /
  `obfuscar.console` / `obfuscar` in `--tool-dir`, `NREA_OBFUSCAR`, or `PATH`. A missing tool fails
  explicitly with exit code 2; it is never treated as success or "clean". Integration tests
  (`crates/nrea-cli/tests/harden.rs`) cover missing tool failure, dry-run no output directory,
  boundary rejection, mock-tool rewriting, manifest/verify, and signing; real-tool working-tree
  evidence exists under `benchmarks/raw/js-protect-demo/` and
  `benchmarks/raw/dotnet-demo-obfuscated/` (uncommitted at audit time, generated 2026-12-16).
- Outputs: `nrea-harden.json` is validated by `schemas/harden.schema.json` (strict schema:
  unknown extra fields rejected; adapter, adapter
  version, tool command, dry-run flag, targets, per-file before/after SHA-256 and sizes, artifact
  byte totals/files, before/after scan summaries, manifest/signing flags, mapping archive label,
  rollback note, notes). `nrea protect --json` reports are validated by `schemas/protect.schema.json`
  (source/output labels, profile, dry-run flag, actions with id/kind/path/status/purpose/reversible/
  destination/detail, copied/removed/archived counts, bytes copied, before/after scan summaries,
  manifest/signing flags, private archive dir, rollback note, notes). Both reports include
  `manifest_written`/`manifest_signed` flags; `nrea-manifest.json` and optional
  `nrea-manifest.sig.json` accompany the output only when `write_manifest` is enabled, the run is
  not a dry-run, and (for signatures) a signing key is supplied. `nrea-harden.json` is root `nrea-*`
  metadata, so it is excluded from the manifest and ignored by verification.
- Rollback: source artifact is never modified; discard the staged output and re-run from the source.
  There is no automatic rollback/cleanup of a partially written output on tool failure (finding F8).

---

## 3. Residual gaps and limitations

### 3.1 General limits (by design and by the nature of client software)

- **Obfuscation/minification are not absolute.** They raise the cost of reading code and remove
  comments/names/structure, but semantics are preserved; constants, strings, control flow, and
  behavior remain observable. Beautifiers, deobfuscators, dynamic tracing, and LLM-assisted analysis
  can recover logic. `javascript-obfuscator`'s own documentation states the free package's output is
  still JavaScript and "fully vulnerable" to automated LLM-based analysis; Obfuscar's documentation
  states string hiding is reversible and `SuppressIldasm` is ignored by modern decompilers.
- **Runtime behavior is observable.** Debuggers, hooks, memory dumps, instrumentation, and network
  observation work against any client binary. NREA does not ship anti-debug, anti-VM, anti-tamper
  runtime, packers, or virtualization, and explicitly refuses analyzer disruption or hidden prompt
  injection.
- **Client-side checks are patchable.** Manifest/signature checks performed by an app on a
  user-controlled device can be bypassed by patching the check or the app. Integrity verification is
  tamper evidence, not proof of trust; server-side validation is authoritative for entitlements,
  economy, scoring, and multiplayer state.
- **Secrets must remain server-side.** Obfuscation is not encryption and does not make embedded
  secrets safe. Never ship API keys, signing keys, or entitlement secrets in client artifacts;
  scanning exists to find and remove them, not to hide them.
- **Compatibility risk.** Terser `module: true` + `toplevel` mangling assumes module semantics;
  javascript-obfuscator can significantly slow and enlarge code; Obfuscar with `KeepPublicApi=false`
  renames public API surface and can break reflection, serialization, DI, XAML, and strong-name
  assemblies (which must be re-signed; NREA does not handle re-signing). Hardening does not run the
  application's functional tests; users must run `nrea verify` and functional tests on the hardened
  output.
- **Private mapping/archive custody is the operator's responsibility.** Obfuscar `Mapping.txt` and
  archived PDBs/source maps de-anonymize or reconstruct the protected release; they must be stored
  outside public output and kept secret.
- **No absolute guarantee / no DRM.** NREA is not a DRM, license manager, or anti-cheat system; it
  does not prevent cracking, piracy, or cheating.

### 3.2 Code-level audit findings (verified by reading the current working tree)

| ID | Severity | Location | Finding |
|---|---|---|---|
| F1 | High | `nrea-protect/src/pipeline.rs:175-189,231-246,374-411`; `nrea-harden/src/harden.rs:173-187,421-441` | `absolutize()` returns a relative path when `canonicalize()` fails on a non-existent relative path. Boundary comparisons against canonical absolute source/output can then return false. A relative `--output out` run from inside the source (or a relative `--mapping-dir out/private` against an absolute output) can bypass the "outside source/output" checks. Relative paths should be anchored to the current directory before comparison (or rejected), and re-checked after directory creation. |
| F2 | High | `nrea-integrity/src/manifest.rs:257-262,474-480` | A truncated verification walk only appends a note; `ok` does not require a complete walk. Files beyond `max_depth`/`max_files`/`max_total_bytes` can exist as "unexpected" without failing verification (`ok: true`, `files_unexpected: 0`). Truncation should fail closed (e.g., `verification_incomplete` issue, `ok=false`). |
| F3 | Medium | `nrea-harden/src/harden.rs:361-375,575-594`; `nrea-protect/src/pipeline.rs:398-405` | Obfuscar runs once per target in a loop; each run's `Mapping.txt` is copied to the same destination, so earlier targets' mappings are overwritten and only the last is reported. Mapping/private directories are created with default permissions (no 0700 on Unix), non-empty mapping directories are not refused, and `fs::copy` follows a pre-existing symlink at the destination. Private key files are also written with default permissions. |
| F4 | Medium (resolved cycle 10) | `nrea-integrity/src/manifest.rs:424-430` vs `integrations/javascript/verify-manifest.mjs`, `integrations/dotnet/NreaVerifier.cs`, Java/Python verifiers | Rust verification verifies the signature over re-serialized canonical manifest bytes; JS and .NET verifiers originally bound the signature to raw manifest file bytes. Resolved: JS/Java/Python/.NET verifiers now canonicalize manifest bytes identically to Rust (reformatted manifests verify; canonical field tampering fails); see `docs/sdk-verifiers.md` and cross-language tests. |
| F5 | Medium | `nrea-harden/src/harden.rs:125,148,443-444,664` | `HardenReport.tool_command` stores the full path of the wrapper script or Obfuscar executable (`script.display()`, `c.display()`). When `--tool-dir` is absolute, the JSON report and console output embed a local user/tool path, contrary to the project's report-sanitization rule. Use a safe label/basename. |
| F6 | Medium | `nrea-harden/src/harden.rs:218` | Obfuscar config sets `SuppressIldasm=true`. Obfuscar's documentation says this only emits `SuppressIldasmAttribute`, which ILSpy/Reflector/JustDecompile/dotPeek ignore ("practically speaking, it is a useless feature"). It adds no real protection and is an anti-disassembly hint that sits awkwardly with NREA's "no analyzer disruption" boundary; decide explicitly whether to keep it and document the decision. |
| F7 | Medium (manifest/signing enforcement fixed) | `nrea-harden/src/harden.rs:609-619,825-841` | `harden` writes `nrea-manifest.json` only when `policy.protect.write_manifest` is true (`audit` disables it), requires `--sign-key` when the policy requires a signed manifest or `sign_manifest`, and signs when a key is supplied. It still does not compose `protect`'s removal/archive actions (PDBs, source maps, dev configs, sensitive assets, prohibited globs stay in the output unless `protect` is run separately). |
| F8 | Medium | `nrea-harden/src/harden.rs:279-304,329-344,505-611` | Failure atomicity: output directory and copied files remain on tool failure/timeout/after-scan failure; `transform_js` uses a predictable temp name `<target>.nrea-harden-tmp-<pid>` and can leave it if `fs::copy` fails; `transform_dotnet` temp work dir cleanup is skipped if config write fails; harden creates output before `copy_tree` validates the walk. Stage into a private temp directory and publish atomically (or clean up on failure). |
| F9 | Low | `nrea-harden/src/harden.rs:453-462,256-258,551-573` | Target validation checks existence/regular-file in source, but not that `copy_tree` will copy it (top-level `nrea-*` metadata targets are skipped by `copy_tree`); dry-run can accept a target that fails after output creation. Report `changes.path` uses the raw `--target` string rather than a normalized relative path. |
| F10 | Low (wording fixed cycle 49) | `nrea-harden/src/harden.rs:161-170,443-449,469-503` | Dry-run "zero filesystem writes" was not strictly true: `dotnet-obfuscar` runs `obfuscar --version` and `scan_directory()` may run external adapters (temp files). CLI/report wording now says zero output/archive/mapping writes and notes optional external adapters may use OS temp files; tool execution side effects remain documented. |
| F11 | Low | `nrea-harden/src/harden.rs:551-573`; `tools/js-hardening/nrea-js-terser.mjs:16-21` | JS hardening archives no name mapping (`nameCache` is not enabled in Terser; javascript-obfuscator identifier cache is not exported), so the operator has no private mapping for post-release symbolication/debugging. Terser wrapper hardcodes `module: true` (ES module semantics), which may change behavior for classic non-module scripts; make module/target mode explicit per release. javascript-obfuscator wrapper leaves `target` at default `browser` while the fixture is Node; verify/configure per target environment. |
| F12 | Low | `nrea-scan/src/scan.rs:27-35` | Secret evidence redaction keeps the first 3 characters of a matched secret (`abc…[redacted N chars]`). The docs claim raw secret values are never copied; partial prefix leakage is still leakage. Redact fully or report only rule/length. |
| F13 | Low (fixed cycle 50) | `nrea-protect/src/pipeline.rs:253-280`; `nrea-harden` CLI | `nrea-harden.json` now has `schemas/harden.schema.json`, and `scripts/validate-schemas.py` validates committed `harden-*.json` reports (checked=126 failed=0 at cycle 50). |

Note: the existing docs (`docs/threat-model.md` §6/§10 and `docs/roadmap.md`) still describe obfuscation
as out of scope/not performed. Once `nrea harden` is committed and released, those statements need a
precise update: executable transformation exists as a staged adapter, while runtime anti-debug/anti-VM,
anti-tamper, virtualization, and absolute-protection claims remain out of scope.

---

## 4. Threat-model mapping

Mapping to the threats in `docs/threat-model.md` (T1–T12). "Protect" = exposure reduction + manifest;
"Integrity" = manifest/Ed25519/provenance; "Harden" = new staged executable adapters.

| Threat | Protect (remove/archive) | Integrity / authenticity | Harden (JS/.NET) | Residual risk / limits |
|---|---|---|---|---|
| T1 Copying / redistribution | Removes non-runtime leaks; does not change binaries | Signed manifest identifies the genuine release | Raises cost of reading/renaming code; Obfuscar/Terser/js-obfuscator do not prevent copying or patching | Client code remains copyable/analyzable; no DRM or license enforcement |
| T2 IP reconstruction | Removes source/PDB/maps/docs that accelerate reconstruction | — | Minification/obfuscation remove names/structure and hide strings/control flow; measured effect depends on tool/model | A determined analyst or LLM can still recover behavior; obfuscation is friction, not prevention |
| T3 AI-assisted understanding | Removes high-signal exposure (source maps, symbols, dev notes) | — | Reduces readable identifiers/comments/string literals; javascript-obfuscator docs note free output remains JavaScript and is still analyzable | Prompt injection/analyzer disruption deliberately not used; benchmark evidence is fixture/model-specific |
| T4 Accidental source exposure | Primary control: scan rules + staging removal/archival | Manifest records exactly what was shipped | — | Pattern/heuristic scanner may miss novel formats or false-positive; binary content is not secret-scanned |
| T5 Artifact tampering | — | Deterministic SHA-256 manifest + Ed25519 signature; `verify` detects modified/missing/unexpected files at rest; provenance binds manifest | Manifest covers hardened files; signing optional unless requested | Runtime patching/hooking/memory modification out of scope; private key custody and trusted public key distribution are essential; truncated-walk gap F2 |
| T6 Resource / artifact substitution | Asset inventory + manifest coverage | Per-file hashes + signature detect substitution after signing | Mapping archive kept private; hardened output re-manifested | Substitution before signing is not detectable; consumers must actually verify; root `nrea-*` metadata is not covered by the manifest |
| T7 Secret leakage | Secret scanning + removal of dev configs; rotation is operator action | — | Does not make embedded secrets safe; string hiding is reversible | Pattern scanners miss encoded/novel secrets; secrets must be server-side; redaction prefix gap F12 |
| T8 Dependency compromise | Optional external checks (gitleaks/syft/osv/trivy/cosign availability) | Manifest detects changed shipped files | External hardening tools are third-party and not vendored/audited | External tools optional and may be missing (UNKNOWN/SKIPPED); transitive dependencies out of NREA control |
| T9 Build substitution | — | Signed manifest + local signed provenance statement (`nrea attest`) bind release contents/tool/profile; deterministic manifest enables diffing | Harden report records adapter/version/target hashes (not yet schema-validated) | Local signed JSON, not a transparency log; does not prove build environment honesty; Obfuscar/Node tool supply chain is operator-managed |
| T10 Client-side trust violation | Architecture advisory recommends server-side decisions | App-side verifier can detect modified files at rest | Obfuscation/renaming raises effort to locate and patch checks | Client checks are patchable; no runtime anti-tamper; server-authoritative validation required |
| T11 Modified package distribution | — | Signed manifest verification by installer/launcher/CI | — | Stores/installers outside NREA control may not verify |
| T12 Analyzer / agent manipulation | Reports are structured JSON/SARIF/HTML; policy forbids prompt injection | — | JS wrappers disable debug/self-defending/dead-code tricks; Obfuscar `SuppressIldasm` is an analyzer hint to revisit (F6) | Third-party tools may misinterpret findings; NREA does not attack analysts or inject instructions |

---

## 5. Bottom line

- `nrea scan`/`protect` are a **release-exposure hygiene and at-rest integrity** tool. They do not
  alter executable code; committed v0.1.0/v0.2.0 evidence shows byte-identical runtime binaries after
  `protect`.
- `nrea harden` is the first **executable-code transformation** path (JS minification/obfuscation,
  .NET obfuscation), with explicit tool setup, staged output, manifest, private mapping archive, and
  explicit failure when tools are missing. It is implemented and mock-tested in the working tree;
  real-tool working-tree evidence exists but is uncommitted, and the findings above (especially F1,
  F2, F3, F5, F7) should be fixed before claiming production-ready hardening.
- Build-level hardening (native compiler/linker flags, .NET trimming/AOT/single-file/debug-symbol
  settings, Unity managed stripping/IL2CPP) is researched in `docs/protection-research.md`; only the
  native flags have first-party working-tree fixture measurements, and IL2CPP was not verified because
  the IL2CPP module was not installed on the build machine.
- All protection remains best-effort friction plus tamper evidence. Secrets and authoritative
  decisions stay server-side; runtime anti-debug/anti-VM, analyzer disruption, hidden prompt
  injection, DRM, and absolute-protection claims remain out of scope.
