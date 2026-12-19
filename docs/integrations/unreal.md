# Unreal Engine release validation

Status: **Experimental** for `.pak` index inspection and IoStore header metadata. This sample is synthetic. Real Unreal Editor / UnrealPak output is NOT MEASURED here.

## What NREA inspects

- Loose sources, PDBs, editor ini, and internal notes in the packaged folder
- Unencrypted Unreal `.pak` indexes when the footer magic `0x5A6F12E1` is present
- `.utoc` header metadata when IoStore magic is present

NREA does not decrypt pak or IoStore data, and it does not rewrite those containers.

## Sample

```bash
bash examples/unreal/validate.sh
```

MEASURED on Linux, `nrea 1.2.0`: **7 → 3** findings. The remaining findings are inside the synthetic pak, which `protect` copies as a runtime file.

## Remediation

1. Exclude `Source/`, `Binaries/*.pdb`, `Config/DefaultEditor.ini`, and `docs/` from the cooked package.
2. Rebuild the pak. Scanning again is the only way to clear pak-entry findings.
3. Treat encryption as an Unreal packaging setting. NREA reports encrypted indexes as incomplete rather than clean.
