# Electron release validation

Status: **Experimental** for ASAR and fuse adapters. The core CLI scans unpacked trees. This sample uses unpacked `resources/app`.

## What NREA inspects

- Source maps, TypeScript/JavaScript under `src/`, development config, and notes
- Optional `integrations/electron/scan-asar.mjs` for packed `app.asar`
- Optional fuse adapter for synthetic fuse sentinels

An `app.asar` file is an archive, not encryption. The core scanner does not open it.

## Sample

```bash
bash examples/electron/validate.sh
```

MEASURED on Linux, `nrea 1.2.0`: **5 → 0** findings on the unpacked tree.

## Remediation

1. Do not ship source maps or `src/` next to the packaged app.
2. If you pack an ASAR, also run the ASAR adapter before calling the release clean.
3. Electron fuses are not a substitute for OS code signing or an NREA manifest.
