# 07 — Harbor Notes (Electron)

Original MIT Electron notes app. `build.sh` compiles TypeScript, installs Electron, and stages an unpacked `resources/app` release layout with source maps.

The Chromium runtime is not committed and is not copied into the NREA scan tree. Smoke runs the packaged main-process module with Node, which is the cloud-compatible functional check.

```bash
bash examples/real-world/07-electron-app/build.sh
bash examples/real-world/07-electron-app/smoke.sh examples/real-world/07-electron-app/dist/release
```
