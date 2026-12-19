# Godot release validation

Status: **Supported** for read-only PCK auditing (formats 1, 2, and 4). The sample `lantern.pck` is format 2, built by `examples/build_artifacts.py`.

## What NREA inspects

PCK header and directory entries, plus bounded text contents: scripts, debug files, dev configs, and notes. Encrypted directories, unsupported versions, and corrupt packs mark the scan incomplete.

## Sample

```bash
bash examples/godot/validate.sh
```

MEASURED on Linux, `nrea 1.2.0`: **8 → 5** findings. Packed PCK entries remain until the export is rebuilt without them.

## Remediation

1. Export without `.gd` sources, debug files, and internal docs.
2. Keep development config out of `res://`.
3. Scan the exported directory, then sign the staged copy.
