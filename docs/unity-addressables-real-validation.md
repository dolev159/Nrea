# Unity Addressables real-build validation (MEASURED, JSON catalog only)

Status: **MEASURED on a real Unity 6000.7.0f1 Editor with Addressables 4.2.0**
(`scripts/unity-addressables-real-e2e.ps1`, evidence under
`benchmarks/raw/unity-addressables-real/`). The Addressables package was resolved from the Unity
Editor's bundled package tarball, without modifying tracked fixtures. The experimental scanner
(`integrations/unity/scan-addressables.mjs`) now recognizes and strictly validates the real
Addressables 4.x runtime `settings.json` schema (`ResourceManagerRuntimeData`) in addition to the
legacy editor-shaped synthetic fixtures. On the real build output it audited all 4 artifacts
(`catalog.json`, `catalog.hash`, `settings.json`, `link.xml`) and exited **0** at `--fail-on high`
with 4 informational findings and no high findings. No actual exposures were found in this build
(0 local paths, 0 remote URLs, 0 secret-like markers); the runtime catalog location uses the runtime
path placeholder `{UnityEngine.AddressableAssets.Addressables.RuntimePath}/catalog.json`.

What was measured and what was not:

- **MEASURED:** offline package availability (Editor bundled tarballs and local caches), a real
  batchmode Addressables content build with `EnableJsonCatalog = true`, real `catalog.json`,
  `catalog.hash`, `settings.json`, `link.xml` and 3 real bundle files, and the updated scanner result
  on that output directory, including real runtime `settings.json` schema validation and catalog
  location load-path reporting.
- **NOT MEASURED:** binary Addressables catalogs (Addressables 4.2.0's default), AssetBundle payload
  contents or decompression, Unity Player/runtime loading, remote/CDN catalogs, encrypted content,
  runtime `settings.json` `SerializedData` byte decoding, other Addressables versions/platforms, and
  rewriting/extraction behavior (none is performed).
- **UPDATED:** `integrations/unity/scan-addressables.mjs` and its tests now support the runtime
  `ResourceManagerRuntimeData` settings schema (strict required/allowed keys, types and 4.x version)
  while keeping legacy synthetic fixtures and fail-closed behavior for unknown/malformed/wrong-type/
  duplicate-key/oversized/secret-like inputs. `docs/unity-addressables-auditing.md` was updated;
  synthetic fixtures were not modified.

## 1. Offline package availability checks

Inspected on 2026-12-17 (UTC) before the real build:

| Location | Observation |
| --- | --- |
| `Editor/Data/Resources/PackageManager/Editor` (Unity 6000.7.0f1) | **Available offline:** `com.unity.addressables-4.2.0.tgz` (133,449,045 bytes, SHA-1 `11fac229378876dce41dd40da7cf5936b06a7fc7`, SHA-256 `e93e07b48076f8149f95b87251d8042571bcf9e1d3d59574ea436ed65ac86de2`), `com.unity.scriptablebuildpipeline-4.0.3.tgz` (254,252 bytes, SHA-1 `8387807a49fb90b069825b1b9433dc5097759ea3`), `com.unity.addressables.android-1.1.1.tgz` (297,676 bytes, not used) |
| `Editor/Data/Resources/PackageManager/BuiltInPackages` (6000.7.0f1) | No `com.unity.addressables` directory; dependencies present: `com.unity.profiling.core` 1.0.3, `com.unity.test-framework` 1.9.0, `com.unity.modules.assetbundle`, `com.unity.modules.imageconversion`, `com.unity.modules.jsonserialize`, `com.unity.modules.unitywebrequest`, `com.unity.modules.unitywebrequestassetbundle` |
| `Editor/Data/Resources/PackageManager/Editor` (Unity 6000.6.11f1, inspected only) | Also ships bundled `com.unity.addressables-2.11.2.tgz` and `com.unity.scriptablebuildpipeline-3.0.3.tgz`; not used for the recorded run |
| `%LOCALAPPDATA%\Unity\cache\packages` | Did not exist before or after the build |
| `%LOCALAPPDATA%\Unity\cache\upm\db` | Present (hashed UPM cache); 0 files/directories named `addressables` |
| `%APPDATA%\Unity\Asset Store-5.x` | Present (4 publisher folders, 7 `.unitypackage` files); 0 entries named `addressables` |
| `fixtures/unity-demo/Packages/manifest.json` | No `com.unity.addressables` dependency |
| `fixtures/unity-demo/Library/PackageCache` | Present (modules only); 0 `addressables` directories |

The temporary project added `"com.unity.addressables": "4.2.0"` to its manifest copy. Unity resolved
46 packages in the temp project. `packages-lock.json` labels the bundled packages as
`"source": "registry"` (UPM's label for registry-origin packages shipped as bundled tarballs), so
the script verifies the actual offline source by hash: the temp `Library/PackageCache` directory
`com.unity.addressables@11fac2293788` has a suffix equal to the first 12 hex characters of the
bundled tarball's SHA-1 (`11fac229378876...`), and
`com.unity.scriptablebuildpipeline@8387807a49fb` matches its bundled tarball's SHA-1 prefix
(`8387807a49fb90...`). The global package cache directory was never created. See
`benchmarks/raw/unity-addressables-real/offline-availability.json` and `package-resolution.json`.

## 2. Real Addressables build setup

The script copies `fixtures/unity-demo` to a temporary directory and never writes tracked fixture
files. In the temp copy only:

- `Assets/Editor/NreaDemoBuild.cs` (+ `.meta`) is removed and `com.nrea.shield` is dropped from the
  manifest, so the fixture player-build script does not require the NREA Shield package.
- `ProjectSettings/ProjectVersion.txt` is set to the selected editor version and `packages-lock.json`
  is deleted so Unity resolves the temp manifest fresh.
- A temporary Editor script (`Assets/Editor/NreaAddressablesBuild.cs`, never present in tracked
  fixtures) runs `Nrea.AddressablesValidation.NreaAddressablesBuild.BuildAll`:
  - creates default Addressables settings (`Addressables/AddressableAssetsData`),
  - sets `EnableJsonCatalog = true` (Addressables 4.2.0 defaults to a binary catalog; the text
    catalog is enabled so the scanner has a real `catalog.json`/`catalog.hash` to audit),
  - creates group `NreaDemoGroup` with `BundledAssetGroupSchema` + `ContentUpdateGroupSchema`,
    `PackTogether`, LZ4 compression, default `Local.BuildPath`/`Local.LoadPath` profile variables,
  - adds `Assets/Scenes/Demo.unity` as addressable entry with address `nrea-demo-scene`,
  - runs `AddressableAssetSettings.BuildPlayerContent(out AddressablesPlayerBuildResult result)`.

Command shape:

```text
Unity.exe -batchmode -nographics -quit -projectPath <temp>/project ^
  -executeMethod Nrea.AddressablesValidation.NreaAddressablesBuild.BuildAll ^
  -logFile <temp>/logs/unity-build-addressables.log
```

Recorded result (final evidence run, `benchmarks/raw/unity-addressables-real/`): Unity exit code
`0`, wall clock `29.142 s`, Addressables
build duration `4.177 s`, `locations=4`, `0` compile errors, `0` compile warnings. The build log
reports `catalogProvider=JsonCatalogProvider` and `buildScript=Default Build Script` (schema-driven
packed build).

## 3. Real build output

The scan target is the real `Library/com.unity.addressables/aa` tree copied to a temp `aa` directory
(7 files). The build also wrote diagnostics outside `aa` (`Library/com.unity.addressables/
AddressablesBuildSteps.json`, `AddressablesBuildTEP.json`, `Windows/addressables_content_state.bin`);
those are not runtime release files and were not part of the scan target.

| Relative path under `aa` | Bytes | SHA-256 |
| --- | ---: | --- |
| `Windows/catalog.json` | 6,735 | `55e6de1f65ad3caa2e11ea45842fd1c34022cf42dd7ccc402f3a08377d1d9995` |
| `Windows/catalog.hash` | 32 | `ba1d7340c45bce766f1cca416617dc901712096501330fe095814a477b4852a5` |
| `Windows/settings.json` | 1,581 | `b3363cfb3b5ae9c182d138a9d078a00f72b4a4205dff60e8e22e2dc6ff0688e8` |
| `Windows/AddressablesLink/link.xml` | 2,023 | `90e4cf7b353080ddc3aaa8a5e451c55908e6fdd9bd3a77d1af220e02a25edb19` |
| `Windows/StandaloneWindows64/161c6cad8d2d02eb63792b6e733f4f6c_monoscripts_5506c709a42ce9854e6ca1fe49cd9cae.bundle` | 1,744 | `cfa1fbef9bf21c318fc57208e195d9cc16a12c3dc75d928d3f9ba505608ab57b` |
| `Windows/StandaloneWindows64/161c6cad8d2d02eb63792b6e733f4f6c_unitybuiltinassets_f9a69c65b75cedea7e36a4ca23b6b144.bundle` | 140,432 | `9466f1fa82215b49a5bde90ad9f11b25071a98ed75c0a3bfea62aae9deaf502b` |
| `Windows/StandaloneWindows64/nreademogroup_scenes_all_133c755de73478d0d1ffe208cbc41f3d.bundle` | 6,672 | `2010ded6bb422ff0a77589fe94974b4c8554d473d2977d7a7aa8f3735624885a` |

The scene bundle filename hash varies between fresh builds because the generated group asset GUID
is random; all recorded values come from the final evidence run (`summary.json`).

## 4. Scanner result on the real output (updated adapter)

Command run by the script:

```text
node integrations/unity/scan-addressables.mjs <temp>/output/aa --json <temp>/evidence/adapter-real-scan.json --fail-on high
```

Result (`adapter-real-scan.json`, `adapter-real-scan-output.txt`):

- Exit code **0** at `--fail-on high`; `scan_complete: true`; `files_found: 7`,
  `files_scanned: 7`, `artifacts_found: 4`, `artifacts_scanned: 4`,
  `non_text_files_observed: 3`; `entries_visited: 10`; no bounds truncation.
- Findings: **4 total** (`critical=0`, `high=0`, `medium=0`, `low=0`, `info=4`), all
  `NREA-ADDR-001` info:
  - `Windows/catalog.json`: strict JSON accepted, parsed complete (`40` string values,
    `15` objects, `5` arrays, max depth `4`); SHA-256 matches the real build output.
  - `Windows/catalog.hash`: inspected, 32 hex chars, hash-like.
  - `Windows/AddressablesLink/link.xml`: inspected, `<linker>` root, 4 assembly elements,
    18 type elements, no DOCTYPE/ENTITY.
  - `Windows/settings.json`: strict JSON accepted, parsed complete (`10` string values, `4` objects,
    `5` arrays, max depth `4`), `settings_schema: "runtime"`, `addressables_version: "4.2.0"`,
    `build_target: "StandaloneWindows64"`, `catalog_location_count: 1`.
- No `NREA-ADDR-008` fail-closed finding. Notes report the runtime settings schema validation
  (`ResourceManagerRuntimeData`, Addressables 4.2.0, target StandaloneWindows64, 1 catalog location)
  and that catalog location `SerializedData` byte arrays are validated but not decoded; the 3 real
  `.bundle` files are non-text and only path-policy checked.
- `load_path_config_total=1`: `Windows/settings.json`
  `$.m_CatalogLocations[0].m_InternalId` key `CatalogLocation.InternalId`, `remote=false`,
  `is_url=false`, value `{UnityEngine.AddressableAssets.Addressables.RuntimePath}/catalog.json`.
- No local absolute paths, remote URLs or secret-like markers were reported (`local_paths_total=0`,
  `remote_urls_total=0`, `secret_like_total=0`). No actual exposures were found in this build.

### Real `settings.json` runtime schema handling

The real Addressables 4.2.0 `settings.json` is runtime `ResourceManagerRuntimeData` with 11
top-level keys:

```text
m_AddressablesVersion, m_buildTarget, m_CatalogLocations, m_CatalogRequestsTimeout,
m_CertificateHandlerType, m_DisableCatalogUpdateOnStart, m_ExtraInitializationData,
m_IsLocalCatalogInBundle, m_LogResourceManagerExceptions, m_maxConcurrentWebRequests,
m_SettingsHash
```

None of the legacy editor settings keys (`m_ProfileSettings`, `m_BuildSettings`, `m_GroupAssets`,
`m_RemoteCatalogLoadPath`, etc.) are present in the real runtime `settings.json`; that is expected
for this schema. The scanner now detects the runtime schema (`m_AddressablesVersion` plus runtime
keys), requires a supported `4.x.y` version and validates the expected required/allowed keys and
types: strings for `m_buildTarget`/`m_SettingsHash`, booleans for the runtime flags, integer bounds
for `m_maxConcurrentWebRequests` (1-1024) and `m_CatalogRequestsTimeout` (>=0), a `SerializedType`
object for `m_CertificateHandlerType`, and `m_CatalogLocations` entries with `m_Keys`/`m_Dependencies`
string arrays, string `m_InternalId`/`m_Provider`, `SerializedType` `m_ResourceType` and byte-array
`SerializedData` (validated 0-255, not decoded). Unknown keys, missing fields, wrong types,
unsupported versions and malformed/duplicate/oversized JSON fail closed with `NREA-ADDR-008` high.
`m_CatalogLocations[].m_InternalId` is recorded as load-path configuration and inspected for local
paths, remote URLs and secret-like values with the same redaction as other config values. The
synthetic legacy editor-shaped fixtures remain supported.

The real `catalog.json` has 13 top-level keys (`m_LocatorId`, `m_BuildResultHash`,
`m_InstanceProviderData`, `m_SceneProviderData`, `m_ResourceProviderData`, `m_ProviderIds`,
`m_InternalIds`, `m_KeyDataString`, `m_BucketDataString`, `m_EntryDataString`, `m_ExtraDataString`,
`m_resourceTypes`, `m_InternalIdPrefixes`). The scanner recognized 10 of its expected keys
(case-sensitive); `m_KeyDataString` differs from the expected `m_KeyData` and `m_resourceTypes`
differs from the expected `m_ResourceTypes`, but enough keys matched for the real catalog to be
parsed. The catalog's 4 `m_InternalIds` use the runtime placeholder
`{UnityEngine.AddressableAssets.Addressables.RuntimePath}/StandaloneWindows64/...` and the asset
path `Assets/Scenes/Demo.unity`; no local absolute paths were found. See
`benchmarks/raw/unity-addressables-real/real-artifact-observations.json`.

## 5. Evidence files and path hygiene

`benchmarks/raw/unity-addressables-real/`:

- `summary.json` - overall MEASURED summary, build facts, package resolution, scanner summary.
- `build-summary.json` - Unity build result, generated files and SHA-256 hashes.
- `offline-availability.json` - editor bundled tarballs, built-in packages, global cache and fixture
  inspection results.
- `package-resolution.json` - temp manifest dependencies, lock entries, package cache hash
  verification against bundled tarballs, scrubbed package-manager log excerpt.
- `real-artifact-observations.json` - real catalog/settings top-level keys, legacy and runtime
  scanner key recognition, runtime schema recognition, catalog internal IDs, and scanner settings
  result (`settings_schema=runtime`, `settingsJsonFailClosed=false`).
- `adapter-real-scan.json` - full scanner JSON report on the real `aa` output.
- `adapter-real-scan-output.txt` - scrubbed scanner console output.

The script stages evidence in a temp directory and refuses to publish if any evidence file contains
a user path, drive path, UNC path, email address, temp path, repo path, temp folder name, or garbled
temp scrub. The final run reported: `no absolute/temp/repo/user/UNC/email paths in evidence (7
files)`. The temporary project/output/log folder is removed before exit unless
`NREA_UNITY_KEEP_TEMP=1`.

## 6. Reproduce

From the repository root on Windows with a Unity Editor that ships bundled Addressables (the
recorded run used Unity `6000.7.0f1`, bundled `com.unity.addressables-4.2.0.tgz`), Node 22+, and no
network package download:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/unity-addressables-real-e2e.ps1
```

Optional environment variables:

- `NREA_UNITY_PATH` - full path to a Unity.exe whose editor has a bundled
  `com.unity.addressables-*.tgz` under `Editor/Data/Resources/PackageManager/Editor`.
- `NREA_UNITY_KEEP_TEMP=1` - keep the temporary project, build log and staged evidence for
  inspection.

The script creates only a temp copy of `fixtures/unity-demo`; it does not modify tracked fixture
files, existing docs, or the scanner, and it does not commit/push anything.

## 7. Limits and follow-up options

- The scanner remains experimental; its `validation_scope` now records the synthetic fixture and
  real Addressables 4.2.0 JSON-catalog/runtime-settings coverage, and still notes that binary
  catalogs, AssetBundle contents and other Addressables versions are not validated.
- Runtime settings schema validation was measured only on Addressables 4.2.0 (StandaloneWindows64,
  JSON catalog) and sanitized synthetic values in tests; other 4.x versions/platforms and optional
  `m_CcdManagedData` builds are not measured.
- Addressables 4.2.0's default binary catalog (`catalog.bin`) is **NOT MEASURED**; this run enabled
  the JSON catalog so the text-catalog scanner could inspect a real catalog. No binary catalog is
  decoded or audited.
- Runtime `settings.json` `SerializedData` byte arrays are validated but not decoded.
- AssetBundle payload contents, compression, runtime loading, player builds and remote/CDN catalog
  configurations are **NOT MEASURED** by this e2e; the 3 real bundle files receive only path-policy
  checks. No rewriting, extraction, decompression or decryption is performed.
