# Packed ASAR integrity (EXPERIMENTAL, development only)

Use this read-only gate **after packaging**, in addition to the [exposure and fuse audits](../../docs/electron-auditing.md). It does not extract files, execute the app or change Electron settings.

```sh
python3 integrations/electron/verify_asar.py fixtures/electron-demo/resources/app.asar
python3 integrations/electron/verify_asar.py resources/app.asar --header-sha256 "$TRUSTED_HEADER_SHA256"
```

Pin the lowercase SHA-256 of **the raw UTF-8 JSON header**, not the framing, parsed object or entire archive. Obtain it from an independent trusted build record, e.g. authenticated release metadata; never derive the expected pin from the download under test. A match (`pin_matched`) binds the inventory and its digests to that pin. Without a pin, `self_consistent` means only that the archive agrees with itself. Both return zero. A rejection returns one and a reason code; usage errors return two. Reports omit filenames and content. Rebuild from trusted inputs on mismatch; do not refresh a pin merely to pass.

Scope: packed regular files only, SHA-256 per file and per 4 MiB block (including the empty digest for an empty file). Require exact coverage, no gaps, overlaps or tails. Reject links, unpacked entries, duplicate JSON keys, case-folded sibling collisions and unsupported layouts. Caps: 4 MiB header, 1 GiB payload, 20,000 entries, directory depth 32. Use immutable inputs under trusted parents; no filesystem race protection. No publisher, sidecar, runtime or code-signature verification. Electron execution and overhead: NOT MEASURED.

## Replay from the repository root

```sh
python3 integrations/electron/test_verify_asar.py
tools_dir=$(mktemp -d)
npm install --prefix "$tools_dir" --ignore-scripts --no-audit --no-fund @electron/asar@4.3.4
node integrations/electron/replay-asar.mjs "$tools_dir/node_modules/@electron/asar"
```

[MEASURED replay](../../benchmarks/raw/electron-demo/packed-integrity.json): the packager supplied an independent header serialization for a first-party archive with an empty file, a multi-block file and a short file. All four block records matched. A payload edit failed a block check. A fresh, changed package was internally consistent but failed the original pin. This tests the packaging boundary, not trust in the build machine. Next: validate on an owner-built signed Electron app and separately inventory unpacked files.
