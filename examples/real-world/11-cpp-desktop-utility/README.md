# 11 — Cask Meter (C++ desktop utility)

Original MIT C++ utility compiled with `g++ -g`. The leaky release keeps debug symbols and a split `.debug` file. `nrea protect --vm` strips and seals the ELF; the smoke test then re-runs `--self-test`.

```bash
bash examples/real-world/11-cpp-desktop-utility/build.sh
bash examples/real-world/11-cpp-desktop-utility/smoke.sh examples/real-world/11-cpp-desktop-utility/dist/release
```
