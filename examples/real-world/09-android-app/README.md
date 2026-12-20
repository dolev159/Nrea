# 09 — Pocket Grove (Android)

Original MIT Android application. `build.sh` produces a genuine APK with `aapt`, `javac`, `dx`, and `zipalign` when the Android SDK build tools are installed.

No emulator is required. Smoke checks APK badging and runs the same `GroveRules` on the desktop JVM.

```bash
bash examples/real-world/09-android-app/build.sh
bash examples/real-world/09-android-app/smoke.sh examples/real-world/09-android-app/dist/release
```
