# Scanner corpus labeling policy

This policy is independent of NREA rule identifiers. Labels describe whether a
release path is an exposure under a documented release-hygiene standard. They
are **not** copied from scanner output.

The corpus is first-party and synthetic. Perfect or near-perfect scores would
still be author-written regression evidence, not independent real-world
accuracy.

## Positive cases

A path is **positive** when a public release ships any of the following:

| Category | Positive when |
|---|---|
| `source-exposure` | Original application source is present (`.ts`, `.cs`, `.java`, `.rs`, `.c`, `.gd`, readable `.js` that is not a minified runtime bundle, or the same inside a JAR/PCK). |
| `source-map` | A JavaScript/TypeScript source map is shipped, including inline `sourceMappingURL` maps. |
| `debug-symbols` | PDB/debug companion files, or a native image compiled with debug sections / `.symtab`. |
| `dev-config` | Development configuration, live dotenv files, Godot `project.godot` in an export, or `appsettings.Development.json`. |
| `private-key` | PEM/OpenSSH private key material. |
| `hardcoded-secret` | Synthetic cloud keys, source-control tokens, JWTs, or secret assignments in text. |
| `internal-doc` | Design notes, writeups, or solution documents. |
| `wasm-metadata` | A core v1 WASM module that still carries a `name` or `.debug_*` custom section. |
| `debug-posture` | Android `debuggable=true`, Node `--inspect`, or Electron `remote-debugging-port`. |
| `archive-source` | A JAR/PCK that contains original source entries. |

## Negative cases

A path is **negative** when it is ordinary release content:

- README / LICENSE / public player docs
- Minified runtime bundles (`*.min.js`, `dist/*.js` without original sources)
- `.env.example` and other env templates
- Production configuration without secrets
- Opaque assets (icons, packed data)
- Stripped native images without debug sections
- XML `*.map` files that are not JavaScript source maps
- Core v1 WASM modules with no name/debug custom sections

## Unsupported / incomplete

These are **not** scored as successful protection and **not** scored as
true negatives:

- WebAssembly modules whose version field is not core v1 (including the
  previously investigated MDN `simple.wasm` version 13 case)
- Truncated or non-module `.wasm` files
- Other formats the scanner fail-closes as incomplete

Unsupported cases are recorded with label `unsupported`. Missing evidence is
never classified as a clean scan.

## Out of scope observations

The following NREA findings are recorded as unlabeled observations and are
excluded from precision/recall:

- `NREA-INT-001` missing integrity manifest
- `NREA-ARCH-001` architecture keyword advisory
- `NREA-NATIVE-006` / `NREA-NATIVE-007` export-name advisories

## Scoring units

- **Labeled case**: one `(project, path, category)` ground-truth row
- **Unique finding**: distinct `(rule_id, path)` pair
- **Raw finding count**: every emitted finding, including duplicates
- **Unlabeled observation**: a finding whose path has no ground-truth row

A positive case is a true positive only when the scanner emits a finding of
the matching category on that path (or on an archive member path
`container!member`). A finding of the wrong category does not convert a miss
into a hit.
