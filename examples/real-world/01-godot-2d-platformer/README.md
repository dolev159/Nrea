# 01 — Ridge Courier (Godot 2D platformer)

Original MIT Godot 4 project. `build.sh` runs a genuine `Godot --export-pack` when the editor binary is available and writes `dist/release/ridge-courier.pck`. The lab does not claim a standalone store executable unless export templates are installed.

The leaky release also stages leftover development files so `nrea scan` has a baseline. `protect --vm` removes those staged exposures. The exported pack remains runnable.

```bash
bash examples/real-world/ensure-toolchains.sh
bash examples/real-world/01-godot-2d-platformer/build.sh
bash examples/real-world/01-godot-2d-platformer/smoke.sh examples/real-world/01-godot-2d-platformer/dist/release
```
