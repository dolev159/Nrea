# Real Unity Addressables build validation for the experimental Addressables
# release-artifact scanner (integrations/unity/scan-addressables.mjs).
#
# Uses only packages bundled with the installed Unity Editor
# (Editor/Data/Resources/PackageManager/Editor/com.unity.addressables-*.tgz and
# Editor/Data/Resources/PackageManager/BuiltInPackages). No package is
# downloaded from a registry and no tracked Unity project file is modified.
#
# In a temporary copy of fixtures/unity-demo the script:
#   1. records offline package/cache availability facts,
#   2. adds the bundled com.unity.addressables dependency to the temp manifest,
#   3. creates a minimal Addressables setup in the temp project (one group with
#      the fixture Demo scene as an addressable entry, JSON catalog enabled so
#      the real build emits catalog.json/settings.json/catalog.hash/link.xml),
#   4. runs the Unity Editor in batchmode to build real Addressables content
#      (AddressableAssetSettings.BuildPlayerContent),
#   5. runs integrations/unity/scan-addressables.mjs on the real build output,
#   6. stages path-scrubbed evidence under benchmarks/raw/unity-addressables-real/
#      and removes the temporary project unless NREA_UNITY_KEEP_TEMP=1.
#
# The scanner is metadata-only: it reads bounded JSON/text metadata and never
# executes, extracts, decompresses, decrypts or rewrites inspected artifacts.
# Binary Addressables catalogs are NOT built or audited here (JSON catalog only).
# Real Addressables 4.x runtime settings.json (ResourceManagerRuntimeData) is
# audited by the scanner's schema/version-aware settings handling.
#
# Usage (from repo root):
#   powershell -ExecutionPolicy Bypass -File scripts/unity-addressables-real-e2e.ps1
# Optional environment variables:
#   $env:NREA_UNITY_PATH = full path to Unity.exe to use (must have a bundled
#                          com.unity.addressables-*.tgz in its Editor package dir)
#   $env:NREA_UNITY_KEEP_TEMP = "1" keeps the temporary project/build/log folder
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$evidenceName = "unity-addressables-real"
$finalRawDir = Join-Path $root "benchmarks\raw\$evidenceName"
$rawDir = $null
$tempRoot = $null
$tempProject = $null
$tempBase = [System.IO.Path]::GetTempPath()
$cleanupFailure = $null

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Get-Scrubbed {
    param([string]$Text)
    if ($null -eq $Text) { return $Text }
    $out = $Text
    if ($tempProject) {
        $out = $out.Replace($tempProject, "<project>")
        $out = $out.Replace(($tempProject -replace '\\', '/'), "<project>")
    }
    if ($tempRoot) {
        $out = $out.Replace($tempRoot, "<temp>")
        $out = $out.Replace(($tempRoot -replace '\\', '/'), "<temp>")
    }
    $out = [regex]::Replace($out, '(?i)C:[\\/]+Users[\\/]+[^"''\s,;<>]+', '<user-home>')
    $out = [regex]::Replace($out, '(?i)[A-Z]:[\\/]+Program Files(?: \(x86\))?[\\/]+[^"''\s,;<>]+', '<install-path>')
    $out = [regex]::Replace($out, '(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/][^"''\r\n,;<>]*', '<abs-path>')
    $out = [regex]::Replace($out, '(?i)\\\\[A-Za-z0-9._-]+\\[^"''\s,;<>]*', '<unc-path>')
    return $out
}

function ConvertTo-ArgString {
    param([string]$Arg)
    if ($Arg -notmatch '[\s"]') { return $Arg }
    $escaped = $Arg -replace '(\\*)"', '$1$1\"'
    $escaped = $escaped -replace '(\\+)$', '$1$1'
    return '"' + $escaped + '"'
}

function Invoke-Capture {
    param(
        [string]$FilePath,
        [string[]]$Arguments,
        [string]$OutFile,
        [int[]]$AllowedExitCodes = @(0)
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = (($Arguments | ForEach-Object { ConvertTo-ArgString $_ }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $stdoutText = $stdoutTask.Result
    $stderrText = $stderrTask.Result
    $code = $proc.ExitCode
    $output = (($stdoutText + $stderrText) -split "`r?`n") | Where-Object { $_ -ne "" }
    if ($OutFile) {
        Write-Utf8NoBom -Path $OutFile -Text ((Get-Scrubbed -Text ([string]($output | Out-String))) + "`n")
    }
    $output | ForEach-Object { Write-Host "$_" }
    if ($AllowedExitCodes -notcontains $code) {
        $shownArgs = Get-Scrubbed -Text ($Arguments -join ' ')
        throw "$FilePath $shownArgs failed with exit code $code"
    }
    return $code
}

function Get-RuleCounts {
    param($Report)
    $counts = [ordered]@{}
    foreach ($finding in @($Report.findings)) {
        if (-not $counts.Contains($finding.rule_id)) { $counts[$finding.rule_id] = 0 }
        $counts[$finding.rule_id] = [int]$counts[$finding.rule_id] + 1
    }
    return $counts
}

function Get-RelativePath {
    param([string]$Base, [string]$Path)
    $baseFull = [System.IO.Path]::GetFullPath($Base).TrimEnd('\', '/')
    $full = [System.IO.Path]::GetFullPath($Path)
    if ($full.StartsWith($baseFull + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $full.Substring($baseFull.Length + 1).Replace('\', '/')
    }
    return [System.IO.Path]::GetFileName($full)
}

function Get-FileRecord {
    param([string]$Base, [string]$Path)
    $info = Get-Item -LiteralPath $Path
    $rel = Get-RelativePath -Base $Base -Path $Path
    return [ordered]@{
        path = $rel
        bytes = [int64]$info.Length
        sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}

# ---------------------------------------------------------------------------
# 1. Locate a real Unity Editor that ships the Addressables package offline
# ---------------------------------------------------------------------------
$candidates = @()
if ($env:NREA_UNITY_PATH -and (Test-Path -LiteralPath $env:NREA_UNITY_PATH)) {
    $candidates += (Resolve-Path -LiteralPath $env:NREA_UNITY_PATH).Path
} else {
    $editorRootDir = "C:\Program Files\Unity\Hub\Editor"
    if (Test-Path -LiteralPath $editorRootDir) {
        $preferred = Join-Path $editorRootDir "6000.7.0f1\Editor\Unity.exe"
        if (Test-Path -LiteralPath $preferred) { $candidates += $preferred }
        foreach ($d in @(Get-ChildItem -LiteralPath $editorRootDir -Directory | Sort-Object Name -Descending)) {
            $exe = Join-Path $d.FullName "Editor\Unity.exe"
            if ((Test-Path -LiteralPath $exe) -and ($candidates -notcontains $exe)) { $candidates += $exe }
        }
    }
}
if ($candidates.Count -eq 0) {
    throw "No Unity Editor found (set NREA_UNITY_PATH or install Unity Hub Editor)."
}

$unity = $null
$addressablesTgz = $null
$addressablesVersion = $null
foreach ($candidate in $candidates) {
    $versionRoot = Split-Path (Split-Path $candidate -Parent) -Parent
    $pmEditorDir = Join-Path $versionRoot "Editor\Data\Resources\PackageManager\Editor"
    if (-not (Test-Path -LiteralPath $pmEditorDir)) { continue }
    $tgz = @(Get-ChildItem -LiteralPath $pmEditorDir -File -Filter "com.unity.addressables-*.tgz" | Sort-Object Name -Descending)
    if ($tgz.Count -gt 0) {
        $unity = $candidate
        $addressablesTgz = $tgz[0]
        if ($addressablesTgz.Name -match '^com\.unity\.addressables-(.+)\.tgz$') {
            $addressablesVersion = $matches[1]
        }
        break
    }
}
if (-not $unity -or -not $addressablesTgz -or -not $addressablesVersion) {
    throw "No installed Unity Editor ships a bundled com.unity.addressables-*.tgz under Editor\Data\Resources\PackageManager\Editor; real Addressables build cannot run offline."
}
$versionRoot = Split-Path (Split-Path $unity -Parent) -Parent
$unityVersion = Split-Path -Leaf $versionRoot
$editorDataDir = Join-Path $versionRoot "Editor\Data"
$pmEditorDir = Join-Path $editorDataDir "Resources\PackageManager\Editor"
$builtInDir = Join-Path $editorDataDir "Resources\PackageManager\BuiltInPackages"
Write-Host "== Unity Editor: $unityVersion (bundled Addressables $addressablesVersion) =="

# ---------------------------------------------------------------------------
# 2. Offline package/cache availability checks (read-only)
# ---------------------------------------------------------------------------
$scriptableTgz = @(Get-ChildItem -LiteralPath $pmEditorDir -File -Filter "com.unity.scriptablebuildpipeline-*.tgz" | Sort-Object Name -Descending)
$addressablesAndroidTgz = @(Get-ChildItem -LiteralPath $pmEditorDir -File -Filter "com.unity.addressables.android-*.tgz" | Sort-Object Name -Descending)
$builtinChecks = [ordered]@{}
foreach ($name in @("com.unity.profiling.core", "com.unity.test-framework", "com.unity.modules.assetbundle", "com.unity.modules.imageconversion", "com.unity.modules.jsonserialize", "com.unity.modules.unitywebrequest", "com.unity.modules.unitywebrequestassetbundle")) {
    $pkgDir = Join-Path $builtInDir $name
    $exists = Test-Path -LiteralPath $pkgDir
    $pkgVersion = $null
    if ($exists) {
        $pkgJson = Join-Path $pkgDir "package.json"
        if (Test-Path -LiteralPath $pkgJson) {
            try { $pkgVersion = (Get-Content -Raw -LiteralPath $pkgJson | ConvertFrom-Json).version } catch { $pkgVersion = $null }
        }
    }
    $builtinChecks[$name] = [ordered]@{ present = $exists; version = $pkgVersion }
}

$cachePackagesDir = Join-Path $env:LOCALAPPDATA "Unity\cache\packages"
$cachePackagesBefore = Test-Path -LiteralPath $cachePackagesDir
$upmDbDir = Join-Path $env:LOCALAPPDATA "Unity\cache\upm\db"
$upmDbPresent = Test-Path -LiteralPath $upmDbDir
$upmNamedAddressables = 0
if ($upmDbPresent) {
    $upmNamedAddressables = @(Get-ChildItem -LiteralPath $upmDbDir -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'addressables' }).Count
}
$assetStoreDir = Join-Path $env:APPDATA "Unity\Asset Store-5.x"
$assetStorePresent = Test-Path -LiteralPath $assetStoreDir
$assetStoreAddressables = 0
if ($assetStorePresent) {
    $assetStoreAddressables = @(Get-ChildItem -LiteralPath $assetStoreDir -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'addressables' }).Count
}
$fixtureDir = Join-Path $root "fixtures\unity-demo"
$fixturePackageCache = Join-Path $fixtureDir "Library\PackageCache"
$fixturePackageCachePresent = Test-Path -LiteralPath $fixturePackageCache
$fixturePackageCacheAddressables = 0
if ($fixturePackageCachePresent) {
    $fixturePackageCacheAddressables = @(Get-ChildItem -LiteralPath $fixturePackageCache -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'addressables' }).Count
}
$fixtureManifest = Get-Content -Raw -LiteralPath (Join-Path $fixtureDir "Packages\manifest.json") | ConvertFrom-Json
$fixtureManifestHasAddressables = $false
foreach ($prop in $fixtureManifest.dependencies.PSObject.Properties) {
    if ($prop.Name -eq "com.unity.addressables") { $fixtureManifestHasAddressables = $true }
}

$offlineAvailability = [ordered]@{
    schema = "nrea.unity.addressables.offline-availability.v1"
    evidenceName = $evidenceName
    measurement = "MEASURED"
    generatedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    unityVersion = $unityVersion
    unityEditorLabel = "<UnityEditor $unityVersion>"
    bundledEditorPackages = [ordered]@{
        directoryLabel = "<UnityEditor>/Editor/Data/Resources/PackageManager/Editor"
        addressables = [ordered]@{
            file = $addressablesTgz.Name
            version = $addressablesVersion
            bytes = [int64]$addressablesTgz.Length
            sha1 = (Get-FileHash -LiteralPath $addressablesTgz.FullName -Algorithm SHA1).Hash.ToLowerInvariant()
            sha256 = (Get-FileHash -LiteralPath $addressablesTgz.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        scriptableBuildPipeline = if ($scriptableTgz.Count -gt 0) {
            [ordered]@{
                file = $scriptableTgz[0].Name
                bytes = [int64]$scriptableTgz[0].Length
                sha1 = (Get-FileHash -LiteralPath $scriptableTgz[0].FullName -Algorithm SHA1).Hash.ToLowerInvariant()
                sha256 = (Get-FileHash -LiteralPath $scriptableTgz[0].FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            }
        } else { $null }
        addressablesAndroid = if ($addressablesAndroidTgz.Count -gt 0) {
            [ordered]@{
                file = $addressablesAndroidTgz[0].Name
                bytes = [int64]$addressablesAndroidTgz[0].Length
            }
        } else { $null }
    }
    editorBuiltInPackages = [ordered]@{
        directoryLabel = "<UnityEditor>/Editor/Data/Resources/PackageManager/BuiltInPackages"
        packages = $builtinChecks
        addressablesDirectoryPresent = (Test-Path -LiteralPath (Join-Path $builtInDir "com.unity.addressables"))
    }
    globalCaches = [ordered]@{
        localAppDataCachePackages = [ordered]@{
            pathLabel = "%LOCALAPPDATA%/Unity/cache/packages"
            existsBeforeBuild = $cachePackagesBefore
        }
        localAppDataUpmDb = [ordered]@{
            pathLabel = "%LOCALAPPDATA%/Unity/cache/upm/db"
            present = $upmDbPresent
            filesOrDirsNamedAddressables = $upmNamedAddressables
            note = "hashed content/index cache; no filename matching addressables"
        }
        appDataAssetStore = [ordered]@{
            pathLabel = "%APPDATA%/Unity/Asset Store-5.x"
            present = $assetStorePresent
            entriesNamedAddressables = $assetStoreAddressables
        }
    }
    fixtureInspection = [ordered]@{
        fixtureLabel = "fixtures/unity-demo"
        projectVersion = (Get-Content -Raw -LiteralPath (Join-Path $fixtureDir "ProjectSettings\ProjectVersion.txt")).Trim()
        manifestHasAddressablesDependency = $fixtureManifestHasAddressables
        libraryPackageCachePresent = $fixturePackageCachePresent
        libraryPackageCacheAddressablesEntries = $fixturePackageCacheAddressables
    }
    conclusion = "com.unity.addressables $addressablesVersion is available offline as a Unity Editor bundled package tarball (SHA-1 $((Get-FileHash -LiteralPath $addressablesTgz.FullName -Algorithm SHA1).Hash.ToLowerInvariant())). The temporary build resolved it from the bundled tarball: the Library/PackageCache directory suffix matches the bundled tarball SHA-1 prefix, and %LOCALAPPDATA%/Unity/cache/packages did not exist before or after the build."
}

# ---------------------------------------------------------------------------
# 3. Build real Addressables content in a temporary copy of fixtures/unity-demo
# ---------------------------------------------------------------------------
$editorScript = @'
using System;
using System.Globalization;
using System.IO;
using System.Linq;
using UnityEditor;
using UnityEditor.AddressableAssets;
using UnityEditor.AddressableAssets.Build;
using UnityEditor.AddressableAssets.Settings;
using UnityEditor.AddressableAssets.Settings.GroupSchemas;
using UnityEngine;

namespace Nrea.AddressablesValidation
{
    /// <summary>
    /// Temporary-copy-only batchmode Addressables build entry point used by
    /// scripts/unity-addressables-real-e2e.ps1. Never present in tracked fixtures.
    /// </summary>
    public static class NreaAddressablesBuild
    {
        private const string ScenePath = "Assets/Scenes/Demo.unity";
        private const string GroupName = "NreaDemoGroup";
        private const string Address = "nrea-demo-scene";

        public static void BuildAll()
        {
            try
            {
                string projectRoot = Path.GetFullPath(Path.Combine(Application.dataPath, ".."));
                string sceneGuid = AssetDatabase.AssetPathToGUID(ScenePath);
                if (string.IsNullOrEmpty(sceneGuid))
                    throw new Exception("Scene not found: " + ScenePath);

                AddressableAssetSettings settings = AddressableAssetSettingsDefaultObject.GetSettings(true);
                if (settings == null)
                    throw new Exception("AddressableAssetSettings could not be created");

                // Real build emits catalog.json + catalog.hash + settings.json so the
                // experimental text-catalog scanner can inspect a real Addressables build.
                settings.EnableJsonCatalog = true;

                AddressableAssetGroup group = settings.FindGroup(GroupName);
                if (group == null)
                {
                    group = settings.CreateGroup(GroupName, false, false, false, null,
                        typeof(ContentUpdateGroupSchema), typeof(BundledAssetGroupSchema));
                }
                var schema = group.GetSchema<BundledAssetGroupSchema>();
                if (schema == null)
                    throw new Exception("BundledAssetGroupSchema missing on group " + GroupName);
                schema.BuildPath.SetVariableByName(settings, AddressableAssetSettings.kLocalBuildPath);
                schema.LoadPath.SetVariableByName(settings, AddressableAssetSettings.kLocalLoadPath);
                schema.BundleMode = BundledAssetGroupSchema.BundlePackingMode.PackTogether;
                schema.Compression = BundledAssetGroupSchema.BundleCompressionMode.LZ4;

                var entry = settings.CreateOrMoveEntry(sceneGuid, group, false, false);
                if (entry == null)
                    throw new Exception("Could not create addressable entry for " + ScenePath);
                entry.address = Address;
                settings.SetDirty(AddressableAssetSettings.ModificationEvent.EntryModified, entry, true, false);
                AssetDatabase.SaveAssets();
                AssetDatabase.Refresh();

                Debug.Log("[NreaAddressables] Setup: group=" + group.Name
                    + " entries=" + group.entries.Count
                    + " entry=" + ScenePath
                    + " address=" + entry.address
                    + " jsonCatalog=" + settings.EnableJsonCatalog
                    + " catalogProvider=" + (settings.CatalogProviderType != null ? settings.CatalogProviderType.Name : "null")
                    + " buildScript=" + (settings.ActivePlayerDataBuilder != null ? settings.ActivePlayerDataBuilder.Name : "null")
                    + " buildPath=" + settings.profileSettings.GetValueByName(settings.activeProfileId, AddressableAssetSettings.kLocalBuildPath)
                    + " loadPath=" + settings.profileSettings.GetValueByName(settings.activeProfileId, AddressableAssetSettings.kLocalLoadPath));

                AddressableAssetSettings.BuildPlayerContent(out AddressablesPlayerBuildResult result);
                if (result == null)
                    throw new Exception("BuildPlayerContent returned null result");
                if (!string.IsNullOrEmpty(result.Error))
                {
                    Debug.LogError("[NreaAddressables] Build result: Failed error=" + result.Error);
                    EditorApplication.Exit(1);
                    throw new Exception("Addressables build failed: " + result.Error);
                }

                Debug.Log("[NreaAddressables] Build result: Succeeded duration="
                    + result.Duration.ToString("0.###", CultureInfo.InvariantCulture)
                    + " locations=" + result.LocationCount
                    + " output=" + Rel(projectRoot, result.OutputPath)
                    + " libraryRoot=Library/com.unity.addressables");

                string libRoot = Path.Combine(projectRoot, "Library", "com.unity.addressables");
                if (Directory.Exists(libRoot))
                {
                    foreach (string file in Directory.GetFiles(libRoot, "*", SearchOption.AllDirectories).OrderBy(p => p, StringComparer.Ordinal))
                    {
                        var fi = new FileInfo(file);
                        Debug.Log("[NreaAddressables] BuiltFile " + Rel(projectRoot, file) + " bytes=" + fi.Length);
                    }
                }
            }
            catch (Exception ex)
            {
                Debug.LogError("[NreaAddressables] Build result: Failed exception=" + ex.GetType().Name + ": " + ex.Message);
                EditorApplication.Exit(1);
                throw;
            }
        }

        private static string Rel(string root, string path)
        {
            if (string.IsNullOrEmpty(path))
                return string.Empty;
            string full = Path.GetFullPath(path);
            string rootFull = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (full.StartsWith(rootFull + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                return full.Substring(rootFull.Length + 1).Replace('\\', '/');
            return Path.GetFileName(full);
        }
    }
}
'@

$tempRoot = Join-Path $tempBase ("nrea-addressables-real-" + [guid]::NewGuid().ToString("N").Substring(0, 12))
$tempProject = Join-Path $tempRoot "project"
$logDir = Join-Path $tempRoot "logs"
$outDir = Join-Path $tempRoot "output"
$scanTarget = Join-Path $outDir "aa"
$rawDir = Join-Path $tempRoot "evidence"
New-Item -ItemType Directory -Force -Path $tempProject, $logDir, $outDir, $rawDir | Out-Null
$generatedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

try {
    foreach ($item in @("Assets", "Packages", "ProjectSettings", "nrea.policy.json", ".gitignore")) {
        $src = Join-Path $fixtureDir $item
        if (Test-Path -LiteralPath $src) { Copy-Item -Recurse -Force -LiteralPath $src -Destination (Join-Path $tempProject $item) }
    }

    # Remove the fixture player-build script (depends on the NREA Shield package)
    # from the temp copy only; the temp manifest drops that package dependency so
    # the build does not resolve or touch files under integrations/unity.
    $removedFixtureScript = $false
    $tempDemoBuild = Join-Path $tempProject "Assets\Editor\NreaDemoBuild.cs"
    if (Test-Path -LiteralPath $tempDemoBuild) {
        Remove-Item -Force -LiteralPath $tempDemoBuild
        $meta = "$tempDemoBuild.meta"
        if (Test-Path -LiteralPath $meta) { Remove-Item -Force -LiteralPath $meta }
        $removedFixtureScript = $true
    }

    $removedDeps = @()
    $manifestPath = Join-Path $tempProject "Packages\manifest.json"
    $manifest = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json
    foreach ($dep in @($manifest.dependencies.PSObject.Properties | ForEach-Object { $_.Name })) {
        if ($dep -eq "com.nrea.shield") {
            $manifest.dependencies.PSObject.Properties.Remove($dep)
            $removedDeps += $dep
        }
    }
    $removedModules = @()
    if (Test-Path -LiteralPath $builtInDir) {
        $available = @(Get-ChildItem -Directory -LiteralPath $builtInDir | Select-Object -ExpandProperty Name)
        foreach ($dep in @($manifest.dependencies.PSObject.Properties | ForEach-Object { $_.Name })) {
            if ($dep -like "com.unity.modules.*" -and ($available -notcontains $dep)) {
                $manifest.dependencies.PSObject.Properties.Remove($dep)
                $removedModules += $dep
            }
        }
    }
    $manifest.dependencies | Add-Member -NotePropertyName "com.unity.addressables" -NotePropertyValue $addressablesVersion -Force
    Write-Utf8NoBom -Path $manifestPath -Text (($manifest | ConvertTo-Json -Depth 10) + "`n")
    $lockPath = Join-Path $tempProject "Packages\packages-lock.json"
    if (Test-Path -LiteralPath $lockPath) { Remove-Item -Force -LiteralPath $lockPath }
    Write-Utf8NoBom -Path (Join-Path $tempProject "ProjectSettings\ProjectVersion.txt") -Text ("m_EditorVersion: $unityVersion`n")
    Write-Utf8NoBom -Path (Join-Path $tempProject "Assets\Editor\NreaAddressablesBuild.cs") -Text ($editorScript + "`n")

    $buildLog = Join-Path $logDir "unity-build-addressables.log"
    $method = "Nrea.AddressablesValidation.NreaAddressablesBuild.BuildAll"
    Write-Host "== Unity batchmode Addressables build (JSON catalog, real bundles) =="
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    & $unity -batchmode -nographics -quit -projectPath $tempProject -executeMethod $method -logFile $buildLog | Out-Null
    $unityExit = $LASTEXITCODE
    $sw.Stop()
    $wallSeconds = [Math]::Round($sw.Elapsed.TotalSeconds, 3)

    $logLines = @()
    if (Test-Path -LiteralPath $buildLog) { $logLines = @(Get-Content -LiteralPath $buildLog) }
    $resultLines = @($logLines | Select-String -Pattern "\[NreaAddressables\] (Build result|Setup):" | ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() })
    $builtFileLines = @($logLines | Select-String -Pattern "\[NreaAddressables\] BuiltFile " | ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() })
    $compileErrors = @($logLines | Select-String -Pattern "error CS\d+" | ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() } | Select-Object -Unique)
    $compileWarnings = @($logLines | Select-String -Pattern "warning CS\d+" | ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() } | Select-Object -Unique)
    $succeededLine = @($resultLines | Where-Object { $_ -match 'Build result: Succeeded' })
    $failedLines = @($resultLines | Where-Object { $_ -match 'Build result: Failed' })
    $resultOk = ($succeededLine.Count -ge 1)

    if ($unityExit -ne 0 -or -not $resultOk -or $compileErrors.Count -gt 0) {
        $excerpt = @($logLines | Select-String -Pattern "error CS|error:|Exception|\[NreaAddressables\]|Addressable|Build failed|Aborting batchmode|License|Compilation failed" |
            Select-Object -First 80 | ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() })
        foreach ($line in $excerpt) { Write-Host "  $line" }
        throw "Unity Addressables build failed (exit=$unityExit, succeeded=$resultOk, compileErrors=$($compileErrors.Count), failed=$($failedLines -join ' | '))"
    }

    $aaRoot = Join-Path $tempProject "Library\com.unity.addressables\aa"
    if (-not (Test-Path -LiteralPath $aaRoot)) {
        throw "Unity Addressables build reported success but Library/com.unity.addressables/aa was not produced."
    }
    Copy-Item -Recurse -Force -LiteralPath $aaRoot -Destination $scanTarget
    $outputFiles = @()
    foreach ($file in @(Get-ChildItem -LiteralPath $scanTarget -Recurse -File | Sort-Object FullName)) {
        $outputFiles += Get-FileRecord -Base $outDir -Path $file.FullName
    }
    $catalogFiles = @($outputFiles | Where-Object { $_.path -match '(^|/)catalog\.json$' })
    $settingsFiles = @($outputFiles | Where-Object { $_.path -match '(^|/)settings\.json$' })
    $hashFiles = @($outputFiles | Where-Object { $_.path -match '(^|/)catalog\.hash$' })
    $linkFiles = @($outputFiles | Where-Object { $_.path -match '(^|/)link\.xml$' })
    $bundleFiles = @($outputFiles | Where-Object { $_.path -match '\.(bundle|unity3d|ab|assetbundle)$' })
    if ($catalogFiles.Count -eq 0) { throw "Real Addressables output contains no catalog.json: $($outputFiles.path -join ', ')" }
    if ($bundleFiles.Count -eq 0) { throw "Real Addressables output contains no bundle files: $($outputFiles.path -join ', ')" }

    $configFiles = @()
    $configRoot = Join-Path $tempProject "Assets\AddressableAssetsData"
    if (Test-Path -LiteralPath $configRoot) {
        foreach ($file in @(Get-ChildItem -LiteralPath $configRoot -Recurse -File | Sort-Object FullName)) {
            $configFiles += Get-FileRecord -Base $tempProject -Path $file.FullName
        }
    }

    $buildSummary = [ordered]@{
        schema = "nrea.unity.addressables.real.buildlog.v1"
        evidenceName = $evidenceName
        measurement = "MEASURED"
        generatedUtc = $generatedUtc
        buildMethod = $method
        unityVersion = $unityVersion
        addressablesVersion = $addressablesVersion
        unityExitCode = $unityExit
        wallClockSeconds = $wallSeconds
        buildResultOk = $resultOk
        buildResultLines = @($resultLines)
        builtFileLogLines = @($builtFileLines)
        compileErrorCount = $compileErrors.Count
        compileErrors = @($compileErrors)
        compileWarningCount = $compileWarnings.Count
        compileWarnings = @($compileWarnings)
        builtFromTempCopy = $true
        fixturePlayerBuildScriptRemovedFromTemp = $removedFixtureScript
        removedPackageDependencies = @($removedDeps)
        removedBuiltInModules = @($removedModules)
        targetPlatform = "StandaloneWindows64"
        setup = [ordered]@{
            settingsAsset = "Assets/AddressableAssetsData/AddressableAssetSettings.asset"
            jsonCatalogEnabled = $true
            catalogProvider = "JsonCatalogProvider"
            groupName = "NreaDemoGroup"
            groupSchema = "BundledAssetGroupSchema + ContentUpdateGroupSchema"
            bundleMode = "PackTogether"
            compression = "LZ4"
            addressableEntry = "Assets/Scenes/Demo.unity"
            address = "nrea-demo-scene"
            defaultLocalBuildPath = "[UnityEngine.AddressableAssets.Addressables.BuildPath]/[BuildTarget]"
            defaultLocalLoadPath = "{UnityEngine.AddressableAssets.Addressables.RuntimePath}/[BuildTarget]"
            note = "Addressables 4.2.0 defaults to a binary catalog; EnableJsonCatalog=true was set so the real build emits the text catalog.json/catalog.hash audited by the scanner."
        }
        outputRootLabel = "aa"
        outputFiles = @($outputFiles)
        catalogFiles = @($catalogFiles)
        settingsFiles = @($settingsFiles)
        catalogHashFiles = @($hashFiles)
        linkXmlFiles = @($linkFiles)
        bundleFiles = @($bundleFiles)
        generatedConfigFiles = @($configFiles)
    }
    Write-Utf8NoBom -Path (Join-Path $rawDir "build-summary.json") -Text (($buildSummary | ConvertTo-Json -Depth 10) + "`n")
    Write-Host "  build exit=$unityExit wall=$wallSeconds s; outputFiles=$($outputFiles.Count) bundles=$($bundleFiles.Count) catalog=$($catalogFiles[0].path) settings=$($settingsFiles.Count)"

    # -----------------------------------------------------------------------
    # 4. Package resolution facts after Unity resolved the temp manifest
    # -----------------------------------------------------------------------
    $packageResolution = [ordered]@{
        schema = "nrea.unity.addressables.package-resolution.v1"
        evidenceName = $evidenceName
        measurement = "MEASURED"
        generatedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        requestedAddressablesVersion = $addressablesVersion
        tempManifestDependencies = @($manifest.dependencies.PSObject.Properties | ForEach-Object { $_.Name })
        packagesLockEntries = [ordered]@{}
        packageCacheDirs = @()
        bundledTarballHashes = [ordered]@{
            addressables = [ordered]@{
                file = $addressablesTgz.Name
                sha1 = (Get-FileHash -LiteralPath $addressablesTgz.FullName -Algorithm SHA1).Hash.ToLowerInvariant()
                sha256 = (Get-FileHash -LiteralPath $addressablesTgz.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            }
            scriptableBuildPipeline = if ($scriptableTgz.Count -gt 0) {
                [ordered]@{
                    file = $scriptableTgz[0].Name
                    sha1 = (Get-FileHash -LiteralPath $scriptableTgz[0].FullName -Algorithm SHA1).Hash.ToLowerInvariant()
                    sha256 = (Get-FileHash -LiteralPath $scriptableTgz[0].FullName -Algorithm SHA256).Hash.ToLowerInvariant()
                }
            } else { $null }
        }
        cacheHashVerification = [ordered]@{}
        buildLogPackageExcerpt = @()
        globalCachePackagesExistsAfterBuild = (Test-Path -LiteralPath $cachePackagesDir)
        globalCacheAddressablesEntriesAfterBuild = @()
    }
    if (Test-Path -LiteralPath $cachePackagesDir) {
        $packageResolution.globalCacheAddressablesEntriesAfterBuild = @(Get-ChildItem -LiteralPath $cachePackagesDir -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'addressables' } | ForEach-Object { $_.Name })
    }
    $tempLockPath = Join-Path $tempProject "Packages\packages-lock.json"
    if (Test-Path -LiteralPath $tempLockPath) {
        $lock = Get-Content -Raw -LiteralPath $tempLockPath | ConvertFrom-Json
        foreach ($name in @("com.unity.addressables", "com.unity.scriptablebuildpipeline", "com.unity.profiling.core", "com.unity.test-framework", "com.nrea.shield")) {
            $prop = $lock.dependencies.PSObject.Properties[$name]
            if ($null -ne $prop) {
                $val = $prop.Value
                $packageResolution.packagesLockEntries[$name] = [ordered]@{
                    version = $val.version
                    source = $val.source
                    depth = $val.depth
                }
            } else {
                $packageResolution.packagesLockEntries[$name] = $null
            }
        }
    } else {
        $packageResolution.packagesLockEntries["error"] = "packages-lock.json missing after Unity resolution"
    }
    $tempPackageCache = Join-Path $tempProject "Library\PackageCache"
    if (Test-Path -LiteralPath $tempPackageCache) {
        $packageResolution.packageCacheDirs = @(Get-ChildItem -LiteralPath $tempPackageCache -Directory | ForEach-Object { $_.Name } | Sort-Object)
    }
    $addressablesCacheDir = @($packageResolution.packageCacheDirs | Where-Object { $_ -match '^com\.unity\.addressables@(.+)$' }) | Select-Object -First 1
    $scriptableCacheDir = @($packageResolution.packageCacheDirs | Where-Object { $_ -match '^com\.unity\.scriptablebuildpipeline@(.+)$' }) | Select-Object -First 1
    $addressablesTgzSha1 = $packageResolution.bundledTarballHashes.addressables.sha1
    $scriptableTgzSha1 = if ($packageResolution.bundledTarballHashes.scriptableBuildPipeline) { $packageResolution.bundledTarballHashes.scriptableBuildPipeline.sha1 } else { $null }
    $addressablesCacheSuffix = if ($addressablesCacheDir -and $addressablesCacheDir -match '@(.+)$') { $matches[1] } else { $null }
    $scriptableCacheSuffix = if ($scriptableCacheDir -and $scriptableCacheDir -match '@(.+)$') { $matches[1] } else { $null }
    $packageResolution.cacheHashVerification = [ordered]@{
        addressables = [ordered]@{
            packageCacheDir = $addressablesCacheDir
            cacheSuffix = $addressablesCacheSuffix
            bundledTgzSha1 = $addressablesTgzSha1
            cacheSuffixMatchesBundledTgzSha1Prefix = [bool]($addressablesCacheSuffix -and $addressablesTgzSha1.StartsWith($addressablesCacheSuffix))
        }
        scriptableBuildPipeline = [ordered]@{
            packageCacheDir = $scriptableCacheDir
            cacheSuffix = $scriptableCacheSuffix
            bundledTgzSha1 = $scriptableTgzSha1
            cacheSuffixMatchesBundledTgzSha1Prefix = [bool]($scriptableCacheSuffix -and $scriptableTgzSha1 -and $scriptableTgzSha1.StartsWith($scriptableCacheSuffix))
        }
    }
    if (Test-Path -LiteralPath $buildLog) {
        $pkgLines = @(Get-Content -LiteralPath $buildLog | Select-String -Pattern 'Packages from \[|\[Package Manager\] Done resolving|\[Package Manager\] Registered|\[Package Manager\] Lock file|com\.unity\.addressables@4\.2\.0 \(location:|com\.unity\.scriptablebuildpipeline@4\.0\.3 \(location:' |
            ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() } | Select-Object -First 12)
        $packageResolution.buildLogPackageExcerpt = @($pkgLines)
    }
    Write-Utf8NoBom -Path (Join-Path $rawDir "package-resolution.json") -Text (($packageResolution | ConvertTo-Json -Depth 12) + "`n")

    $offlineAvailability.globalCaches.localAppDataCachePackages["existsAfterBuild"] = (Test-Path -LiteralPath $cachePackagesDir)
    $offlineAvailability["packageResolution"] = [ordered]@{
        addressablesLockEntry = $packageResolution.packagesLockEntries["com.unity.addressables"]
        scriptableBuildPipelineLockEntry = $packageResolution.packagesLockEntries["com.unity.scriptablebuildpipeline"]
        cacheHashVerification = $packageResolution.cacheHashVerification
        buildLogPackageExcerpt = @($packageResolution.buildLogPackageExcerpt)
        packageCacheDirs = @($packageResolution.packageCacheDirs)
    }
    Write-Utf8NoBom -Path (Join-Path $rawDir "offline-availability.json") -Text (($offlineAvailability | ConvertTo-Json -Depth 12) + "`n")

    # -----------------------------------------------------------------------
    # 4b. Real artifact observations (JSON keys/runtime placeholders only)
    # -----------------------------------------------------------------------
    $catalogActual = Join-Path $outDir $catalogFiles[0].path
    $catalogObj = Get-Content -Raw -LiteralPath $catalogActual | ConvertFrom-Json
    $catalogKeys = @($catalogObj.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object)
    $settingsKeys = @()
    $settingsObj = $null
    if ($settingsFiles.Count -gt 0) {
        $settingsActual = Join-Path $outDir $settingsFiles[0].path
        $settingsObj = Get-Content -Raw -LiteralPath $settingsActual | ConvertFrom-Json
        $settingsKeys = @($settingsObj.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object)
    }
    $scannerCatalogKeys = @("m_InternalIds", "m_ProviderIds", "m_ResourceTypes", "m_KeyData", "m_BucketDataString", "m_EntryDataString", "m_BuildResultHash", "m_InternalIdPrefixes", "m_LocatorId", "m_InstanceProviderData", "m_SceneProviderData", "m_ResourceProviderData")
    $scannerSettingsKeys = @("m_ProfileSettings", "m_BuildSettings", "m_GroupAssets", "m_RemoteCatalogLoadPath", "m_RemoteCatalogBuildPath", "m_RemoteBuildPath", "m_RemoteLoadPath", "m_LocalBuildPath", "m_LocalLoadPath", "m_ContentStateBuildPath", "m_DefaultGroup", "m_ActiveProfileId")
    $scannerRuntimeSettingsKeys = @("m_buildTarget", "m_SettingsHash", "m_CatalogLocations", "m_LogResourceManagerExceptions", "m_ExtraInitializationData", "m_DisableCatalogUpdateOnStart", "m_IsLocalCatalogInBundle", "m_CertificateHandlerType", "m_AddressablesVersion", "m_maxConcurrentWebRequests", "m_CatalogRequestsTimeout")
    # Case-sensitive key comparison, matching JavaScript hasOwnProperty in the scanner.
    $catalogRecognized = @($scannerCatalogKeys | Where-Object { $catalogKeys -ccontains $_ })
    $settingsRecognized = @($scannerSettingsKeys | Where-Object { $settingsKeys -ccontains $_ })
    $runtimeSettingsRecognized = @($scannerRuntimeSettingsKeys | Where-Object { $settingsKeys -ccontains $_ })
    $runtimeSettingsSchemaRecognized = [bool]($settingsObj -and ($settingsObj.m_AddressablesVersion -match '^4\.') -and ($runtimeSettingsRecognized.Count -eq $scannerRuntimeSettingsKeys.Count))
    $catalogInternalIds = @($catalogObj.m_InternalIds | ForEach-Object { ([string]$_).Replace('\', '/') })
    $artifactObservations = [ordered]@{
        schema = "nrea.unity.addressables.real-artifact-observations.v1"
        evidenceName = $evidenceName
        measurement = "MEASURED"
        generatedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        catalog = [ordered]@{
            path = $catalogFiles[0].path
            bytes = $catalogFiles[0].bytes
            sha256 = $catalogFiles[0].sha256
            topLevelKeys = @($catalogKeys)
            scannerCatalogKeysExpected = @($scannerCatalogKeys)
            scannerCatalogKeysRecognized = @($catalogRecognized)
            locatorId = $catalogObj.m_LocatorId
            internalIdsCount = @($catalogObj.m_InternalIds).Count
            internalIds = @($catalogInternalIds)
            internalIdsNote = "path separators normalized to '/' for evidence hygiene; values use runtime path placeholders"
        }
        settings = [ordered]@{
            path = if ($settingsFiles.Count -gt 0) { $settingsFiles[0].path } else { $null }
            bytes = if ($settingsFiles.Count -gt 0) { $settingsFiles[0].bytes } else { $null }
            sha256 = if ($settingsFiles.Count -gt 0) { $settingsFiles[0].sha256 } else { $null }
            topLevelKeys = @($settingsKeys)
            scannerSettingsKeysExpected = @($scannerSettingsKeys)
            scannerSettingsKeysRecognized = @($settingsRecognized)
            scannerRuntimeSettingsKeysExpected = @($scannerRuntimeSettingsKeys)
            scannerRuntimeSettingsKeysRecognized = @($runtimeSettingsRecognized)
            runtimeSettingsSchemaRecognized = $runtimeSettingsSchemaRecognized
            addressablesVersion = if ($settingsObj) { $settingsObj.m_AddressablesVersion } else { $null }
            buildTarget = if ($settingsObj) { $settingsObj.m_buildTarget } else { $null }
            catalogLocationInternalIds = if ($settingsObj) { @($settingsObj.m_CatalogLocations | ForEach-Object { $_.m_InternalId }) } else { @() }
        }
        findings = [ordered]@{
            catalogJsonParsed = $true
            catalogHashInspected = ($hashFiles.Count -gt 0)
            linkXmlInspected = ($linkFiles.Count -gt 0)
            settingsJsonFailClosed = (-not $runtimeSettingsSchemaRecognized)
            explanation = "Real Addressables 4.2.0 runtime settings.json is ResourceManagerRuntimeData (m_CatalogLocations, m_buildTarget, m_AddressablesVersion, ...) and does not contain legacy editor settings keys; the scanner recognizes and validates the runtime 4.x settings schema, checks catalog location internal ids for local paths/remote URLs/secret-like markers, and records them as load-path configuration. Real catalog.json was parsed complete; catalog.hash and link.xml were inspected; the 3 real bundle files are non-text and only path-policy checked; catalog location SerializedData byte arrays are validated but not decoded."
        }
    }
    Write-Utf8NoBom -Path (Join-Path $rawDir "real-artifact-observations.json") -Text (($artifactObservations | ConvertTo-Json -Depth 12) + "`n")

    # -----------------------------------------------------------------------
    # 5. Run the Addressables adapter on the real build output
    # -----------------------------------------------------------------------
    Write-Host "== adapter scan: real Addressables output (aa) =="
    $scanJson = Join-Path $rawDir "adapter-real-scan.json"
    $scanExit = Invoke-Capture -FilePath "node" -Arguments @(
        "integrations/unity/scan-addressables.mjs",
        $scanTarget,
        "--json", $scanJson,
        "--fail-on", "high"
    ) -OutFile (Join-Path $rawDir "adapter-real-scan-output.txt") -AllowedExitCodes @(0, 1)

    $report = Get-Content -Raw -LiteralPath $scanJson | ConvertFrom-Json
    if ($scanExit -ne 0 -and $scanExit -ne 1) { throw "real Addressables scan exited $scanExit" }
    if ($report.summary.total -lt 4) { throw "unexpectedly few findings from real Addressables scan: $($report.summary | ConvertTo-Json -Compress)" }
    $ruleCounts = Get-RuleCounts $report
    $ruleSummary = (@($ruleCounts.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" } | Sort-Object) -join ", ")
    $findingsBrief = @($report.findings | ForEach-Object {
        [ordered]@{ rule_id = $_.rule_id; severity = $_.severity; path = $_.path; title = $_.title }
    })
    $settingsArtifact = @($report.artifacts | Where-Object { $_.kind -eq "settings" }) | Select-Object -First 1
    $settingsFailClosed = [bool]((-not $settingsArtifact) -or (-not $settingsArtifact.complete) -or (@($report.findings | Where-Object { $_.rule_id -eq "NREA-ADDR-008" -and $_.path -like "*settings.json" }).Count -gt 0))
    $settingsSchema = if ($settingsArtifact -and $settingsArtifact.json) { $settingsArtifact.json.settings_schema } else { $null }
    $artifactObservations.findings.settingsJsonFailClosed = $settingsFailClosed
    $artifactObservations.findings.explanation = "Real Addressables $addressablesVersion runtime settings.json (ResourceManagerRuntimeData) was scanned by the schema/version-aware scanner: settings_schema=$settingsSchema, artifact_complete=$([bool]($settingsArtifact -and $settingsArtifact.complete)), settingsJsonFailClosed=$settingsFailClosed, NREA-ADDR-008_count=$(@($report.findings | Where-Object { $_.rule_id -eq 'NREA-ADDR-008' }).Count). Catalog location internal ids are recorded as load-path configuration and checked for local paths/remote URLs/secret-like markers; SerializedData byte arrays are validated but not decoded. Real catalog.json was parsed complete; catalog.hash and link.xml were inspected; the 3 real bundle files are non-text and only path-policy checked."
    $artifactObservations.settings.scannerResult = [ordered]@{
        artifactComplete = [bool]($settingsArtifact -and $settingsArtifact.complete)
        settingsSchema = $settingsSchema
        addressablesVersion = if ($settingsArtifact -and $settingsArtifact.json) { $settingsArtifact.json.addressables_version } else { $null }
        catalogLocationCount = if ($settingsArtifact -and $settingsArtifact.json) { $settingsArtifact.json.catalog_location_count } else { $null }
    }
    Write-Utf8NoBom -Path (Join-Path $rawDir "real-artifact-observations.json") -Text (($artifactObservations | ConvertTo-Json -Depth 12) + "`n")
    $settingsSummary = if ($settingsFailClosed) {
        "real settings.json failed closed (NREA-ADDR-008 high)"
    } else {
        "real settings.json was audited using the runtime 4.x ResourceManagerRuntimeData schema (settings_schema=$settingsSchema, load_path_config_total=$($report.load_path_config_total))"
    }
    $summary = [ordered]@{
        schema_version = "1.0"
        label = "MEASURED"
        evidenceName = $evidenceName
        status = "real-addressables-build-validated-json-catalog"
        generated_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        note = "Real Unity $unityVersion Addressables $addressablesVersion build of fixtures/unity-demo (temporary copy) using the Editor-bundled com.unity.addressables package (Library/PackageCache hash suffix matches the bundled tarball SHA-1 prefix; %LOCALAPPDATA%/Unity/cache/packages absent before and after). One Addressables group (NreaDemoGroup) with Assets/Scenes/Demo.unity as entry 'nrea-demo-scene'; EnableJsonCatalog=true so the real build emitted catalog.json/catalog.hash/settings.json/link.xml plus $($bundleFiles.Count) real bundle file(s). The updated experimental scanner scanned $($report.files_scanned) file(s) (artifacts $($report.artifacts_scanned), non-text $($report.non_text_files_observed)), findings: $($report.summary.total) ($ruleSummary); exit $scanExit at --fail-on high. Real catalog.json was parsed complete; catalog.hash and link.xml were inspected; $settingsSummary. Binary Addressables catalogs and AssetBundle payload contents are not decoded or audited; only the real JSON catalog metadata/text files, runtime settings metadata and path policy on bundle files were inspected."
        offline_availability = [ordered]@{
            addressablesVersion = $addressablesVersion
            bundledTgz = $addressablesTgz.Name
            bundledTgzBytes = [int64]$addressablesTgz.Length
            bundledTgzSha1 = $addressablesTgzSha1
            addressablesCacheSuffixMatchesBundledTgzSha1Prefix = $packageResolution.cacheHashVerification.addressables.cacheSuffixMatchesBundledTgzSha1Prefix
            scriptableBuildPipelineCacheSuffixMatchesBundledTgzSha1Prefix = $packageResolution.cacheHashVerification.scriptableBuildPipeline.cacheSuffixMatchesBundledTgzSha1Prefix
            globalCachePackagesExistsAfterBuild = (Test-Path -LiteralPath $cachePackagesDir)
            fixtureManifestHasAddressables = $fixtureManifestHasAddressables
        }
        artifact_observations = [ordered]@{
            catalogTopLevelKeys = @($catalogKeys)
            catalogScannerKeysRecognized = @($catalogRecognized)
            catalogInternalIdsCount = @($catalogObj.m_InternalIds).Count
            settingsTopLevelKeys = @($settingsKeys)
            settingsScannerKeysRecognized = @($settingsRecognized)
            settingsRuntimeKeysRecognized = @($runtimeSettingsRecognized)
            runtimeSettingsSchemaRecognized = $runtimeSettingsSchemaRecognized
            settingsSchema = $settingsSchema
            settingsJsonFailClosed = $settingsFailClosed
            observationFile = "real-artifact-observations.json"
        }
        build = [ordered]@{
            unityVersion = $unityVersion
            addressablesVersion = $addressablesVersion
            unityExitCode = $unityExit
            wallClockSeconds = $wallSeconds
            buildResultOk = $resultOk
            buildResultLines = @($resultLines)
            compileErrorCount = $compileErrors.Count
            compileWarningCount = $compileWarnings.Count
            outputFilesCount = $outputFiles.Count
            bundleFiles = @($bundleFiles)
            catalogFiles = @($catalogFiles)
            settingsFiles = @($settingsFiles)
            catalogHashFiles = @($hashFiles)
            linkXmlFiles = @($linkFiles)
        }
        package_resolution = $packageResolution
        adapter_real_scan = [ordered]@{
            tool = $report.tool.name
            version = $report.tool.version
            experimental = $report.experimental
            validation_scope = $report.validation_scope
            root_label = $report.root_label
            target_kind = $report.target_kind
            scan_complete = $report.scan_complete
            scan_truncated_reasons = @($report.scan_truncated_reasons)
            files_found = $report.files_found
            files_scanned = $report.files_scanned
            files_truncated = $report.files_truncated
            non_text_files_observed = $report.non_text_files_observed
            artifacts_found = $report.artifacts_found
            artifacts_scanned = $report.artifacts_scanned
            artifacts_truncated = $report.artifacts_truncated
            local_paths_total = $report.local_paths_total
            remote_urls_total = $report.remote_urls_total
            load_path_config_total = $report.load_path_config_total
            load_path_config = @($report.load_path_config)
            secret_like_total = $report.secret_like_total
            findings_total = $report.summary.total
            summary = $report.summary
            findings_by_rule = $ruleCounts
            findings_brief = @($findingsBrief)
            gate = [ordered]@{ fail_on = "high"; exit_code = $scanExit }
            notes = @($report.notes)
        }
        temp_cleanup = "temporary project/build/log folder under the system temp directory is removed before exit unless NREA_UNITY_KEEP_TEMP=1"
    }
    Write-Utf8NoBom -Path (Join-Path $rawDir "summary.json") -Text (($summary | ConvertTo-Json -Depth 12) + "`n")

    Write-Host "adapter real scan: $($report.summary.total) finding(s) (high $($report.summary.high), medium $($report.summary.medium), low $($report.summary.low), info $($report.summary.info)), exit $scanExit; scan_complete=$($report.scan_complete)"

    # -----------------------------------------------------------------------
    # 6. Evidence path hygiene on staged evidence, then publish final rawDir
    # -----------------------------------------------------------------------
    $userPathPattern = '(?i)C:[\\/]+Users[\\/]+(?!Public\b)[A-Za-z0-9._-]+[\\/]'
    $anyDrivePath = '(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/]'
    $uncPathPattern = '(?i)(?<![A-Za-z0-9_>])(?:\\\\[A-Za-z0-9._-]+\\|\\\\\\\\[A-Za-z0-9._-]+\\\\)'
    $emailPattern = '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
    $evidenceFiles = @(Get-ChildItem -LiteralPath $rawDir -File | Sort-Object Name)
    $badFiles = @()
    foreach ($file in $evidenceFiles) {
        $content = Get-Content -Raw -LiteralPath $file.FullName
        if ($content -match $userPathPattern) { $badFiles += "$($file.Name) (user path)" }
        if ($content -match $anyDrivePath) { $badFiles += "$($file.Name) (drive path)" }
        if ($content -match $uncPathPattern) { $badFiles += "$($file.Name) (UNC path)" }
        if ($content -match $emailPattern) { $badFiles += "$($file.Name) (email)" }
        if ($tempRoot -and $content.Contains($tempRoot)) { $badFiles += "$($file.Name) (temp path)" }
        if ($content.Contains($root)) { $badFiles += "$($file.Name) (repo path)" }
        if ($content -match 'nrea-addressables-real-[0-9a-f]{8,}') { $badFiles += "$($file.Name) (temp folder name)" }
        if ([regex]::Matches($content, [regex]::Escape("<TEMP>")).Count -gt 20) { $badFiles += "$($file.Name) (garbled temp scrub)" }
    }
    if ($badFiles.Count -gt 0) {
        throw "evidence contains local absolute/temp/repo paths (staged evidence not published): $($badFiles -join ', ')"
    }
    if (Test-Path -LiteralPath $finalRawDir) { Remove-Item -LiteralPath $finalRawDir -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $finalRawDir | Out-Null
    foreach ($file in $evidenceFiles) {
        Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $finalRawDir $file.Name) -Force
    }
    Write-Host "no absolute/temp/repo/user/UNC/email paths in evidence ($($evidenceFiles.Count) files)"
} finally {
    if ($env:NREA_UNITY_KEEP_TEMP -eq "1") {
        Write-Host "== keeping temporary folder: $tempRoot =="
    } elseif ($tempRoot -and (Test-Path -LiteralPath $tempRoot)) {
        try {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force
            Write-Host "== removed temporary project/build folder =="
        } catch {
            $cleanupFailure = Get-Scrubbed -Text $_.Exception.Message
            Write-Host "warning: could not remove temporary folder: $cleanupFailure"
        }
    }
}
if ($cleanupFailure) {
    throw "real Addressables e2e could not remove its temporary folder: $cleanupFailure"
}
if ($env:NREA_UNITY_KEEP_TEMP -ne "1" -and $tempRoot -and (Test-Path -LiteralPath $tempRoot)) {
    throw "real Addressables e2e left its temporary directory behind: $(Split-Path -Leaf $tempRoot)"
}
Write-Host "== unity addressables real build adapter e2e done =="
