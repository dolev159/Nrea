# Unity release validation

Status: **Supported** for directory scanning, staged protection, signed manifests, and the Unity Editor package in `integrations/unity/` when a real Editor build is available. This guide's sample is a synthetic player layout.

## What NREA inspects

- Loose shipped sources (`.cs`), PDBs, source maps, development JSON, and internal notes
- Synthetic or real PE player binaries for debug metadata (`NREA-NATIVE-*`)
- Optional IL2CPP metadata and AssetBundle adapters documented in `docs/unity-il2cpp-auditing.md` and `docs/unity-assetbundle-auditing.md`

NREA does not virtualize Unity native players or IL2CPP machine code.

## Sample

```bash
bash examples/unity/validate.sh
```

MEASURED on Linux, `nrea 1.2.0`: **8 → 1** findings. The remaining finding is native metadata on the synthetic PE after stripping.

## Editor hook

The UPM package `integrations/unity/` can run `nrea scan` after a successful player build. Verified previously on Unity 6000.7.0f1 and 6000.6.11f1. Other versions are not claimed here.

## Remediation

1. Build a non-development player.
2. Do not ship `*_BackUpThisFolder_ButDontShipItWithYourGame`, PDBs, or generated C++.
3. Run `nrea scan` on the player folder and fail the CI job on high.
4. Sign the staged copy and verify it in the release pipeline.
