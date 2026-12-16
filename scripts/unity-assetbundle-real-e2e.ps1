# Real Unity AssetBundle (UnityFS) build validation for the experimental
# metadata auditing adapter.
#
# Builds real AssetBundles from the first-party fixtures/unity-demo project with
# a real Unity Editor (batchmode, BuildPipeline.BuildAssetBundles, Windows
# Standalone 64 target) in a temporary copy of the fixture, so tracked fixture
# sources, generated .meta files and fixtures/unity-demo/Builds are never
# modified. Builds three variants of the fixture scene:
#   - nrea-demo-uncompressed.bundle  (BuildAssetBundleOptions.UncompressedAssetBundle)
#   - nrea-demo-default.bundle       (BuildAssetBundleOptions.None, Unity default)
#   - nrea-demo-lz4.bundle           (BuildAssetBundleOptions.ChunkBasedCompression)
# Then runs integrations/unity/scan-unityfs.mjs on the produced real bundle
# directory and on each single real bundle, writes path-scrubbed raw evidence
# to benchmarks/raw/unity-assetbundle-real/ and removes the temporary build
# folder unless NREA_UNITY_KEEP_TEMP=1.
#
# The adapter is metadata-only: it reads bounded UnityFS header/blocks-info
# metadata in memory and never extracts, decompresses, decrypts, rewrites,
# executes or parses serialized asset contents. Compressed blocks-info bundles
# are reported as partial/uninspected honestly (never as parsed data).
#
# Usage (from repo root):
#   powershell -ExecutionPolicy Bypass -File scripts/unity-assetbundle-real-e2e.ps1
# Optional environment variables:
#   $env:NREA_UNITY_PATH = full path to Unity.exe to use
#   $env:NREA_UNITY_KEEP_TEMP = "1" keeps the temporary project/build/log folder
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$evidenceName = "unity-assetbundle-real"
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

function Get-BundleRecord {
    param($Bundle)
    return [ordered]@{
        path = $Bundle.path
        bytes = $Bundle.bytes
        sha256 = $Bundle.sha256
        signature = $Bundle.signature
        format_version = $Bundle.format_version
        unity_version = $Bundle.unity_version
        unity_revision = $Bundle.unity_revision
        declared_bundle_size = $Bundle.declared_bundle_size
        compressed_blocks_info_size = $Bundle.compressed_blocks_info_size
        uncompressed_blocks_info_size = $Bundle.uncompressed_blocks_info_size
        flags_raw = $Bundle.flags_raw
        compression = $Bundle.compression
        compression_code = $Bundle.compression_code
        blocks_info_at_end = $Bundle.blocks_info_at_end
        blocks_and_directory_combined = $Bundle.blocks_and_directory_combined
        block_info_need_padding_at_start = $Bundle.block_info_need_padding_at_start
        encryption_status = $Bundle.encryption_status
        encryption_flag = $Bundle.encryption_flag
        blocks_info_offset = $Bundle.blocks_info_offset
        blocks_info_ratio = $Bundle.blocks_info_ratio
        blocks_info_readable = $Bundle.blocks_info_readable
        complete = $Bundle.complete
        limited_reasons = @($Bundle.limited_reasons)
        trailing_bytes = $Bundle.trailing_bytes
        data_area_start = $Bundle.data_area_start
        block_count = $Bundle.block_count
        blocks_total_uncompressed = $Bundle.blocks_total_uncompressed
        blocks_total_compressed = $Bundle.blocks_total_compressed
        compressed_blocks = $Bundle.compressed_blocks
        block_compression_counts = $Bundle.block_compression_counts
        compression_ratio = $Bundle.compression_ratio
        node_count = $Bundle.node_count
        node_paths = @($Bundle.node_paths)
        node_paths_truncated = $Bundle.node_paths_truncated
        unsafe_node_count = $Bundle.unsafe_node_count
        unsafe_node_paths = @($Bundle.unsafe_node_paths)
        suspicious_ratio = $Bundle.suspicious_ratio
        suspicious_uncompressed_size = $Bundle.suspicious_uncompressed_size
        error = $Bundle.error
    }
}

function Get-BundleSummary {
    param($Bundle, $Report, [int]$ExitCode, [string]$FailOn)
    $record = Get-BundleRecord -Bundle $Bundle
    $record["target_kind"] = $Report.target_kind
    $record["root_label"] = $Report.root_label
    $record["findings_total"] = $Report.summary.total
    $record["summary"] = $Report.summary
    $record["findings_by_rule"] = (Get-RuleCounts $Report)
    $record["gate"] = [ordered]@{ fail_on = $FailOn; exit_code = $ExitCode }
    $record["notes"] = @($Report.notes)
    return $record
}

$editorScript = @'
using System;
using System.IO;
using Nrea.Demo;
using UnityEditor;
using UnityEditor.SceneManagement;
using UnityEngine;
using UnityEngine.SceneManagement;

namespace Nrea.DemoEditor
{
    /// <summary>
    /// Temporary-copy-only batchmode AssetBundle build entry point used by
    /// scripts/unity-assetbundle-real-e2e.ps1. Never present in tracked fixtures.
    /// </summary>
    public static class NreaBundleBuild
    {
        private const string ScenePath = "Assets/Scenes/Demo.unity";

        public static void BuildAll()
        {
            EnsureScene();
            string outDir = Environment.GetEnvironmentVariable("NREA_BUNDLE_OUTPUT");
            if (string.IsNullOrEmpty(outDir))
            {
                outDir = Path.Combine("Builds", "AssetBundles");
            }
            outDir = Path.GetFullPath(outDir);
            Directory.CreateDirectory(outDir);

            BuildVariant(outDir, "uncompressed", "nrea-demo-uncompressed", BuildAssetBundleOptions.UncompressedAssetBundle);
            BuildVariant(outDir, "default", "nrea-demo-default", BuildAssetBundleOptions.None);
            BuildVariant(outDir, "lz4", "nrea-demo-lz4", BuildAssetBundleOptions.ChunkBasedCompression);
        }

        private static void BuildVariant(string outDir, string variant, string bundleName, BuildAssetBundleOptions options)
        {
            var build = new AssetBundleBuild
            {
                assetBundleName = bundleName + ".bundle",
                assetBundleVariant = "",
                assetNames = new[] { ScenePath }
            };
            AssetBundleManifest manifest = BuildPipeline.BuildAssetBundles(
                outDir,
                new[] { build },
                options,
                BuildTarget.StandaloneWindows64);
            if (manifest == null)
            {
                Debug.LogError("[NreaBundle] Build result: Failed variant=" + variant + " options=" + options);
                EditorApplication.Exit(1);
                throw new Exception("AssetBundle build failed for variant " + variant);
            }
            Debug.Log("[NreaBundle] Build result: Succeeded variant=" + variant + " bundle=" + bundleName + ".bundle options=" + options);
        }

        private static void EnsureScene()
        {
            string sceneDir = Path.GetDirectoryName(ScenePath);
            if (!Directory.Exists(sceneDir))
            {
                Directory.CreateDirectory(sceneDir);
                AssetDatabase.Refresh();
            }
            if (File.Exists(ScenePath))
            {
                return;
            }
            Scene scene = EditorSceneManager.NewScene(NewSceneSetup.EmptyScene, NewSceneMode.Single);
            var go = new GameObject("NreaDemo");
            go.AddComponent<DemoRuntime>();
            EditorSceneManager.SaveScene(scene, ScenePath);
            AssetDatabase.Refresh();
        }
    }
}
'@

# ---------------------------------------------------------------------------
# 1. Locate a real Unity Editor (prefer 6000.6.11f1, else newest installed)
# ---------------------------------------------------------------------------
$candidates = @()
if ($env:NREA_UNITY_PATH -and (Test-Path -LiteralPath $env:NREA_UNITY_PATH)) {
    $candidates += (Resolve-Path -LiteralPath $env:NREA_UNITY_PATH).Path
} else {
    $editorRootDir = "C:\Program Files\Unity\Hub\Editor"
    $preferred = Join-Path $editorRootDir "6000.6.11f1\Editor\Unity.exe"
    if (Test-Path -LiteralPath $preferred) {
        $candidates += $preferred
    }
    if (Test-Path -LiteralPath $editorRootDir) {
        foreach ($d in @(Get-ChildItem -LiteralPath $editorRootDir -Directory | Sort-Object Name -Descending)) {
            $exe = Join-Path $d.FullName "Editor\Unity.exe"
            if ((Test-Path -LiteralPath $exe) -and ($candidates -notcontains $exe)) { $candidates += $exe }
        }
    }
}
if ($candidates.Count -eq 0) {
    throw "No Unity Editor found (set NREA_UNITY_PATH or install Unity Hub Editor)."
}
$unity = $candidates[0]
$unityVersion = Split-Path -Leaf (Split-Path -Parent (Split-Path -Parent $unity))
Write-Host "== Unity Editor: $unityVersion =="

# ---------------------------------------------------------------------------
# 2. Build real AssetBundles in a temporary copy of fixtures/unity-demo
# ---------------------------------------------------------------------------
$fixture = Join-Path $root "fixtures\unity-demo"
$tempRoot = Join-Path $tempBase ("nrea-assetbundle-real-" + [guid]::NewGuid().ToString("N").Substring(0, 12))
$tempProject = Join-Path $tempRoot "project"
$logDir = Join-Path $tempRoot "logs"
$outDir = Join-Path $tempRoot "bundles"
$rawDir = Join-Path $tempRoot "evidence"
New-Item -ItemType Directory -Force -Path $tempProject, $logDir, $outDir, $rawDir | Out-Null
$generatedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$expectedBundles = @("nrea-demo-uncompressed.bundle", "nrea-demo-default.bundle", "nrea-demo-lz4.bundle")

try {
    foreach ($item in @("Assets", "Packages", "ProjectSettings", "nrea.policy.json", ".gitignore")) {
        $src = Join-Path $fixture $item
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
    $builtInDir = Join-Path (Split-Path (Split-Path $unity -Parent) -Parent) "Editor\Data\Resources\PackageManager\BuiltInPackages"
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
    Write-Utf8NoBom -Path $manifestPath -Text ($manifest | ConvertTo-Json -Depth 10)
    $lockPath = Join-Path $tempProject "Packages\packages-lock.json"
    if (Test-Path -LiteralPath $lockPath) { Remove-Item -Force -LiteralPath $lockPath }
    Write-Utf8NoBom -Path (Join-Path $tempProject "ProjectSettings\ProjectVersion.txt") -Text ("m_EditorVersion: $unityVersion`n")

    Write-Utf8NoBom -Path (Join-Path $tempProject "Assets\Editor\NreaBundleBuild.cs") -Text ($editorScript + "`n")

    $buildLog = Join-Path $logDir "unity-build-assetbundles.log"
    $method = "Nrea.DemoEditor.NreaBundleBuild.BuildAll"
    Write-Host "== Unity batchmode AssetBundle build (uncompressed, default, LZ4) =="
    $env:NREA_BUNDLE_OUTPUT = $outDir
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    & $unity -batchmode -nographics -quit -projectPath $tempProject -executeMethod $method -logFile $buildLog | Out-Null
    $unityExit = $LASTEXITCODE
    $sw.Stop()
    Remove-Item Env:\NREA_BUNDLE_OUTPUT -ErrorAction SilentlyContinue
    $wallSeconds = [Math]::Round($sw.Elapsed.TotalSeconds, 3)

    $logLines = @()
    if (Test-Path -LiteralPath $buildLog) { $logLines = @(Get-Content -LiteralPath $buildLog) }
    $resultLines = @($logLines | Select-String -Pattern "\[NreaBundle\] Build result:" | ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() })
    $compileErrors = @($logLines | Select-String -Pattern "error CS\d+" | ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() } | Select-Object -Unique)
    $compileWarnings = @($logLines | Select-String -Pattern "warning CS\d+" | ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() } | Select-Object -Unique)
    $succeededLines = @($resultLines | Where-Object { $_ -match 'Build result: Succeeded' })
    $resultOk = ($succeededLines.Count -eq $expectedBundles.Count)
    $missing = @()
    foreach ($name in $expectedBundles) {
        if (-not (Test-Path -LiteralPath (Join-Path $outDir $name))) { $missing += $name }
    }
    if ($unityExit -ne 0 -or -not $resultOk -or $compileErrors.Count -gt 0 -or $missing.Count -gt 0) {
        $excerpt = @($logLines | Select-String -Pattern "error CS|error:|Exception|An error occurred|Build failed|Aborting batchmode|License|\[NreaBundle\]" |
            Select-Object -First 60 | ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() })
        foreach ($line in $excerpt) { Write-Host "  $line" }
        throw "Unity AssetBundle build failed (exit=$unityExit, succeeded=$($succeededLines.Count)/$($expectedBundles.Count), compileErrors=$($compileErrors.Count), missing=$($missing -join ','))"
    }

    $builtBundles = @()
    foreach ($name in $expectedBundles) {
        $path = Join-Path $outDir $name
        $info = Get-Item -LiteralPath $path
        $sha = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        $builtBundles += [ordered]@{ file = $name; bytes = [int64]$info.Length; sha256 = $sha }
        Write-Host "  built $name ($($info.Length) bytes) sha256 $sha"
    }

    $buildSummary = [ordered]@{
        schema = "nrea.unity.assetbundle.real.buildlog.v1"
        evidenceName = $evidenceName
        measurement = "MEASURED"
        generatedUtc = $generatedUtc
        buildMethod = $method
        unityVersion = $unityVersion
        unityExitCode = $unityExit
        wallClockSeconds = $wallSeconds
        buildResultOk = $resultOk
        buildResultLines = @($resultLines)
        compileErrorCount = $compileErrors.Count
        compileErrors = @($compileErrors)
        compileWarningCount = $compileWarnings.Count
        compileWarnings = @($compileWarnings)
        outputLabel = "bundles"
        builtFromTempCopy = $true
        fixturePlayerBuildScriptRemovedFromTemp = $removedFixtureScript
        removedPackageDependencies = @($removedDeps)
        removedBuiltInModules = @($removedModules)
        targetPlatform = "StandaloneWindows64"
        bundledAsset = "Assets/Scenes/Demo.unity"
        variants = @(
            [ordered]@{ file = "nrea-demo-uncompressed.bundle"; buildOptions = "UncompressedAssetBundle" },
            [ordered]@{ file = "nrea-demo-default.bundle"; buildOptions = "None" },
            [ordered]@{ file = "nrea-demo-lz4.bundle"; buildOptions = "ChunkBasedCompression" }
        )
        bundles = $builtBundles
    }
    Write-Utf8NoBom -Path (Join-Path $rawDir "build-summary.json") -Text (($buildSummary | ConvertTo-Json -Depth 8) + "`n")
    Write-Host "  build exit=$unityExit wall=$wallSeconds s; bundles=$($builtBundles.Count)"

    # -----------------------------------------------------------------------
    # 3. Run the UnityFS adapter on the real bundle directory + single bundles
    # -----------------------------------------------------------------------
    Write-Host "== adapter scan: real AssetBundle directory =="
    $dirJson = Join-Path $rawDir "adapter-real-dir-scan.json"
    $dirExit = Invoke-Capture -FilePath "node" -Arguments @(
        "integrations/unity/scan-unityfs.mjs",
        $outDir,
        "--json", $dirJson,
        "--fail-on", "high"
    ) -OutFile (Join-Path $rawDir "adapter-real-dir-scan-output.txt") -AllowedExitCodes @(0)

    $singleScans = [ordered]@{}
    foreach ($variant in @(
        @{ key = "uncompressed"; file = "nrea-demo-uncompressed.bundle" },
        @{ key = "default"; file = "nrea-demo-default.bundle" },
        @{ key = "lz4"; file = "nrea-demo-lz4.bundle" }
    )) {
        Write-Host "== adapter scan: single real bundle ($($variant.key)) =="
        $json = Join-Path $rawDir "adapter-real-single-$($variant.key)-scan.json"
        $exit = Invoke-Capture -FilePath "node" -Arguments @(
            "integrations/unity/scan-unityfs.mjs",
            (Join-Path $outDir $variant.file),
            "--json", $json,
            "--fail-on", "high"
        ) -OutFile (Join-Path $rawDir "adapter-real-single-$($variant.key)-scan-output.txt") -AllowedExitCodes @(0)
        $report = Get-Content -Raw -LiteralPath $json | ConvertFrom-Json
        if ($report.summary.critical -ne 0 -or $report.summary.high -ne 0) {
            throw "unexpected high/critical finding in single bundle scan $($variant.key): $($report.summary | ConvertTo-Json -Compress)"
        }
        if (@($report.bundles).Count -ne 1) { throw "single bundle scan $($variant.key) returned $(@($report.bundles).Count) bundle records" }
        $record = @($report.bundles)[0]
        $singleRuleCounts = Get-RuleCounts $report
        $singleRuleKeys = (@($singleRuleCounts.Keys | Sort-Object) -join ',')
        if ($record.complete) {
            if ($singleRuleKeys -ne 'NREA-UNITYFS-001' -or $report.summary.medium -ne 1 -or $report.summary.high -ne 0 -or $report.summary.critical -ne 0) {
                throw "unexpected finding rule/severity set in complete single bundle scan $($variant.key): $($report.summary | ConvertTo-Json -Compress) rules=$singleRuleKeys"
            }
        } else {
            if ($singleRuleKeys -ne 'NREA-UNITYFS-002' -or $report.summary.info -ne 1 -or $report.summary.high -ne 0 -or $report.summary.critical -ne 0) {
                throw "unexpected finding rule/severity set in partial single bundle scan $($variant.key): $($report.summary | ConvertTo-Json -Compress) rules=$singleRuleKeys"
            }
        }
        $expected = $builtBundles | Where-Object { $_.file -eq $variant.file }
        if ($record.sha256 -ne $expected.sha256) { throw "single bundle scan $($variant.key) sha256 mismatch" }
        $singleScans[$variant.key] = Get-BundleSummary -Bundle $record -Report $report -ExitCode $exit -FailOn "high"
    }

    $dirReport = Get-Content -Raw -LiteralPath $dirJson | ConvertFrom-Json
    if ($dirExit -ne 0) { throw "real bundle dir scan exited $dirExit (expected 0)" }
    if ($dirReport.summary.critical -ne 0 -or $dirReport.summary.high -ne 0) {
        throw "unexpected high/critical finding in real bundle dir scan: $($dirReport.summary | ConvertTo-Json -Compress)"
    }
    if ($dirReport.bundles_found -ne $expectedBundles.Count -or $dirReport.bundles_scanned -ne $expectedBundles.Count) {
        throw "expected $($expectedBundles.Count) bundles in real bundle dir, found=$($dirReport.bundles_found) scanned=$($dirReport.bundles_scanned)"
    }
    $dirBundles = @()
    foreach ($record in @($dirReport.bundles)) {
        $expected = $builtBundles | Where-Object { $_.file -eq $record.path }
        if ($null -eq $expected) { throw "unexpected bundle record in dir scan: $($record.path)" }
        if ($record.sha256 -ne $expected.sha256) { throw "dir scan sha256 mismatch for $($record.path)" }
        $dirBundles += Get-BundleRecord -Bundle $record
    }

    # All three variants are built from the same scene and options; assert the
    # header facts agree so the summary note cannot misdescribe one variant.
    $firstRecord = @($dirReport.bundles)[0]
    foreach ($record in @($dirReport.bundles)) {
        foreach ($field in @("format_version", "unity_version", "unity_revision", "flags_raw", "compression", "compression_code")) {
            if ($record.$field -ne $firstRecord.$field) {
                throw "real bundle header field '$field' differs between $($firstRecord.path) and $($record.path)"
            }
        }
    }

    $completeCount = @($dirReport.bundles | Where-Object { $_.complete }).Count
    $partialCount = @($dirReport.bundles | Where-Object { -not $_.complete }).Count
    $ruleCounts = Get-RuleCounts $dirReport
    $ruleSummary = (@($ruleCounts.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" } | Sort-Object) -join ", ")
    $ruleKeys = (@($ruleCounts.Keys | Sort-Object) -join ',')
    $allComplete = $completeCount -eq @($dirReport.bundles).Count
    $allPartial = $completeCount -eq 0
    if (-not ($allComplete -or $allPartial)) {
        throw "mixed complete/partial real bundle results are not expected for this fixture: complete=$completeCount partial=$partialCount"
    }
    if ($allComplete) {
        if ($ruleKeys -ne 'NREA-UNITYFS-001' -or [int]$ruleCounts['NREA-UNITYFS-001'] -ne $completeCount -or $dirReport.summary.medium -ne $completeCount -or $dirReport.summary.high -ne 0 -or $dirReport.summary.critical -ne 0 -or $dirReport.summary.low -ne 0 -or $dirReport.summary.info -ne 0) {
            throw "unexpected finding rule/severity set for complete real bundles: $ruleSummary summary=$($dirReport.summary | ConvertTo-Json -Compress)"
        }
    } else {
        if ($ruleKeys -ne 'NREA-UNITYFS-002' -or [int]$ruleCounts['NREA-UNITYFS-002'] -ne $partialCount -or $dirReport.summary.info -ne $partialCount -or $dirReport.summary.high -ne 0 -or $dirReport.summary.critical -ne 0 -or $dirReport.summary.medium -ne 0 -or $dirReport.summary.low -ne 0) {
            throw "unexpected finding rule/severity set for partial real bundles: $ruleSummary summary=$($dirReport.summary | ConvertTo-Json -Compress)"
        }
    }
    $bundleFacts = @($dirReport.bundles | ForEach-Object {
        "$($_.path): complete=$($_.complete), limited_reasons=[$(@($_.limited_reasons) -join ', ')], block_count=$($_.block_count), node_count=$($_.node_count)"
    }) -join "; "
    $headerSummary = "All three real bundles declare UnityFS format $($firstRecord.format_version), header unity_version '$($firstRecord.unity_version)', header unity_revision '$($firstRecord.unity_revision)', flags_raw $($firstRecord.flags_raw) (0x$('{0:X}' -f [int]$firstRecord.flags_raw)) and blocks-info compression $($firstRecord.compression) (code $($firstRecord.compression_code))"
    if ($allPartial) {
        $status = "real-build-validated-header-facts-only-partial"
        $parsedFieldRecords = @($dirReport.bundles | Where-Object { $null -ne $_.block_count -or $null -ne $_.node_count -or @($_.node_paths).Count -gt 0 }).Count
        if ($parsedFieldRecords -eq 0) {
            $note = "Real Unity $unityVersion BuildPipeline.BuildAssetBundles build of fixtures/unity-demo (temporary copy). $headerSummary. The adapter reports every real bundle as partial/uninspected (findings: $ruleSummary; exit 0 at --fail-on high) with header facts only. No block count, node count, node paths or data-block metadata was parsed for any real bundle ($bundleFacts); no data-block decompression, decryption, extraction, rewriting or serialized asset parsing was performed."
        } else {
            $note = "Real Unity $unityVersion BuildPipeline.BuildAssetBundles build of fixtures/unity-demo (temporary copy). $headerSummary. The adapter reports every real bundle as partial/uninspected (findings: $ruleSummary; exit 0 at --fail-on high). Partial bundle records reported metadata fields ($bundleFacts); no data-block decompression, decryption, extraction, rewriting or serialized asset parsing was performed."
        }
    } else {
        $status = "real-build-validated-complete-metadata"
        $note = "Real Unity $unityVersion BuildPipeline.BuildAssetBundles build of fixtures/unity-demo (temporary copy). $headerSummary. The adapter parsed all three real bundles completely (findings: $ruleSummary; exit 0 at --fail-on high). Bundle facts: $bundleFacts. Only bounded in-memory LZ4/LZ4HC blocks-info decompression was performed; no data-block decompression, decryption, extraction, rewriting or serialized asset parsing was performed."
    }
    $uncompressedRecord = @($dirReport.bundles | Where-Object { $_.path -eq "nrea-demo-uncompressed.bundle" })[0]
    $uncompressedComplete = [bool]$uncompressedRecord.complete
    $obsNote = if ($completeCount -eq 0) {
        "Real Unity $unityVersion bundles store header unity_version '$($firstRecord.unity_version)' with the editor version in unity_revision '$($firstRecord.unity_revision)' and declare blocks-info compression $($firstRecord.compression) (flags 0x$('{0:X}' -f [int]$firstRecord.flags_raw)) even for UncompressedAssetBundle; the adapter parses only header facts and reports partial/uninspected (no blocks/nodes parsed)."
    } else {
        "Real Unity $unityVersion bundles store header unity_version '$($firstRecord.unity_version)' with the editor version in unity_revision '$($firstRecord.unity_revision)' and declare blocks-info compression $($firstRecord.compression) (flags 0x$('{0:X}' -f [int]$firstRecord.flags_raw)); adapter complete bundles: $completeCount of $($dirReport.bundles.Count). Bounded in-memory LZ4/LZ4HC blocks-info decompression was used for metadata parsing only; data blocks were never read, decompressed, decrypted or extracted."
    }

    $summary = [ordered]@{
        schema_version = "1.0"
        label = "MEASURED"
        evidenceName = $evidenceName
        status = $status
        uncompressed_metadata_complete = $uncompressedComplete
        generated_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        note = $note
        feasibility = [ordered]@{
            unityVersion = $unityVersion
            editorFound = $true
        }
        header_observations = [ordered]@{
            format_version = $uncompressedRecord.format_version
            header_unity_version_string = $uncompressedRecord.unity_version
            header_unity_revision_string = $uncompressedRecord.unity_revision
            flags_raw = $uncompressedRecord.flags_raw
            flags_hex = ("0x{0:X}" -f [int]$uncompressedRecord.flags_raw)
            blocks_info_compression = $uncompressedRecord.compression
            blocks_info_compression_code = $uncompressedRecord.compression_code
            adapter_encryption_status = $uncompressedRecord.encryption_status
            adapter_limited_reasons = @($uncompressedRecord.limited_reasons)
            parsed_block_or_node_metadata = [bool]($completeCount -gt 0)
            note = $obsNote
        }
        build = $buildSummary
        adapter_limits = $dirReport.limits
        adapter_real_dir_scan = [ordered]@{
            tool = $dirReport.tool.name
            version = $dirReport.tool.version
            experimental = $dirReport.experimental
            root_label = $dirReport.root_label
            target_kind = $dirReport.target_kind
            bundles_found = $dirReport.bundles_found
            bundles_scanned = $dirReport.bundles_scanned
            bundles_truncated = $dirReport.bundles_truncated
            complete_bundles = @($dirReport.bundles | Where-Object { $_.complete }).Count
            partial_bundles = @($dirReport.bundles | Where-Object { -not $_.complete }).Count
            findings_total = $dirReport.summary.total
            summary = $dirReport.summary
            findings_by_rule = (Get-RuleCounts $dirReport)
            gate = [ordered]@{ fail_on = "high"; exit_code = $dirExit }
            notes = @($dirReport.notes)
        }
        real_bundles = $dirBundles
        adapter_real_single_uncompressed = $singleScans["uncompressed"]
        adapter_real_single_default = $singleScans["default"]
        adapter_real_single_lz4 = $singleScans["lz4"]
        temp_cleanup = "temporary project/bundle/log folder under the system temp directory is removed before exit unless NREA_UNITY_KEEP_TEMP=1"
    }
    Write-Utf8NoBom -Path (Join-Path $rawDir "summary.json") -Text (($summary | ConvertTo-Json -Depth 12) + "`n")

    Write-Host "adapter real dir scan: $($dirReport.summary.total) finding(s) (high $($dirReport.summary.high), medium $($dirReport.summary.medium), low $($dirReport.summary.low), info $($dirReport.summary.info)), exit $dirExit"
    foreach ($key in @("uncompressed", "default", "lz4")) {
        $s = $singleScans[$key]
        $state = if ($s.complete) { "complete" } else { "partial (" + (@($s.limited_reasons) -join ", ") + ")" }
        Write-Host "adapter single ${key}: format=$($s.format_version) compression=$($s.compression) flags=0x$('{0:X}' -f [int]$s.flags_raw) $state; findings=$($s.findings_total), exit $($s.gate.exit_code)"
    }
    # -----------------------------------------------------------------------
    # 4. Evidence path hygiene on staged evidence, then publish final rawDir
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
        if ($content -match 'nrea-assetbundle-real-[0-9a-f]{8,}') { $badFiles += "$($file.Name) (temp folder name)" }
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
    Remove-Item Env:\NREA_BUNDLE_OUTPUT -ErrorAction SilentlyContinue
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
    throw "real AssetBundle e2e could not remove its temporary folder: $cleanupFailure"
}
if ($env:NREA_UNITY_KEEP_TEMP -ne "1" -and $tempRoot -and (Test-Path -LiteralPath $tempRoot)) {
    throw "real AssetBundle e2e left its temporary directory behind: $(Split-Path -Leaf $tempRoot)"
}
Write-Host "== unity assetbundle real build adapter e2e done =="
