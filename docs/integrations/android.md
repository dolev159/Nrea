# Android release validation

Status: **Experimental**. The core CLI scans directories and text manifests. Packed APK/AAB internals are inspected by `integrations/android/scan-apk.mjs`, not by the Rust scanner.

## What the core CLI inspects

On an unpacked tree:

- `AndroidManifest.xml` with `android:debuggable="true"` (`NREA-DBG-002`)
- Shipped Java/Kotlin sources, source maps, development config, and notes

`protect` does not rewrite the manifest. The debuggable finding stays until the Gradle build changes.

## Packed archives

```bash
node integrations/android/scan-apk.mjs examples/android/release-apk
```

The adapter parses ZIP entries, text or binary manifests, and bounded DEX metadata. It does not decompile, sign, or rewrite APKs or AABs. The sample AAB stores its manifest at `base/manifest/AndroidManifest.xml`. AAB support is ZIP-level inspection, not Play bundle validation.

MEASURED core scan of the unpacked sample, Linux, `nrea 1.2.0`: **6 → 1** findings. The remaining finding is the debuggable manifest.

MEASURED adapter scan of `examples/android/release-apk`, Node v22: **10 findings** (6 high, 4 medium). Both `lantern.apk` and `lantern.aab` report `android:debuggable="true"`, a shipped Java source, a source map, a development config, and internal notes. The adapter exits 1. Packed APK/AAB findings are reported by the Node adapter, not by `nrea scan`.

## Remediation

1. Set `debuggable` false and `minifyEnabled` true in the release build type.
2. Do not package `src/`, source maps, or mapping files into `assets/`.
3. Scan both the unpacked staging directory and, when present, the APK/AAB with the adapter.
