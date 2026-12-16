# Unity AssetBundle (UnityFS) metadata-auditing e2e on the synthetic first-party fixture.
# Experimental adapter: rebuilds the synthetic UnityFS bundles under
# fixtures/unity-demo/assetbundles/ (idempotence check), runs the fixture
# self-test and adapter tests, runs the optional UnityFS adapter on the fixture
# directory and single bundles (including policy-gate and partial/uninspected
# evidence), runs the real `nrea scan` + `nrea report` on the fixture bundle
# directory, and writes raw evidence under benchmarks/raw/unity-demo-assetbundle/
# plus benchmarks/results/unity-assetbundle-dashboard.html.
# No Unity Editor, Unity runtime or real Unity asset is used. The adapter parses
# bounded UnityFS header/blocks-info metadata in memory (no extraction,
# decompression or decryption), so no temp extraction tree is needed.
# Usage (from repo root): powershell -ExecutionPolicy Bypass -File scripts/unity-assetbundle-e2e.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$rawDir = Join-Path $root "benchmarks\raw\unity-demo-assetbundle"
New-Item -ItemType Directory -Force -Path $rawDir | Out-Null
$resultsDir = Join-Path $root "benchmarks\results"
New-Item -ItemType Directory -Force -Path $resultsDir | Out-Null
$dashboard = Join-Path $resultsDir "unity-assetbundle-dashboard.html"
$tempRoot = $null

$nrea = Join-Path $root "target\release\nrea.exe"
if (-not (Test-Path $nrea)) {
    Write-Host "== build nrea (release) =="
    & cargo build --release -p nrea-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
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
    $psi.Arguments = (($Arguments | ForEach-Object {
        if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
    }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdoutText = $proc.StandardOutput.ReadToEnd()
    $stderrText = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    $code = $proc.ExitCode
    $output = (($stdoutText + $stderrText) -split "`r?`n") | Where-Object { $_ -ne "" }
    if ($OutFile) {
        $clean = [string]($output | Out-String)
        if ($root) {
            $clean = $clean -replace [regex]::Escape([string]$root), '<REPO>'
        }
        if ($tempRoot) {
            $clean = $clean -replace [regex]::Escape([string]$tempRoot), '<TEMP>'
        }
        [System.IO.File]::WriteAllText($OutFile, $clean, (New-Object System.Text.UTF8Encoding($false)))
    }
    $output | ForEach-Object { Write-Host "$_" }
    if ($AllowedExitCodes -notcontains $code) {
        throw "$FilePath $($Arguments -join ' ') failed with exit code $code"
    }
    return $code
}

Write-Host "== build synthetic UnityFS bundles (idempotence check) =="
$buildScript = "fixtures/unity-demo/assetbundles/build-bundles.mjs"
$fixtureDir = Join-Path $root "fixtures\unity-demo\assetbundles"
& node $buildScript
if ($LASTEXITCODE -ne 0) { throw "build-bundles.mjs failed with exit code $LASTEXITCODE" }
$hashBefore = @{}
foreach ($bundle in Get-ChildItem -Path $fixtureDir -Filter "*.bundle" -File | Sort-Object Name) {
    $hashBefore[$bundle.Name] = (Get-FileHash -Algorithm SHA256 -Path $bundle.FullName).Hash.ToLowerInvariant()
}
& node $buildScript | Out-Null
if ($LASTEXITCODE -ne 0) { throw "second build-bundles.mjs failed with exit code $LASTEXITCODE" }
foreach ($bundle in Get-ChildItem -Path $fixtureDir -Filter "*.bundle" -File | Sort-Object Name) {
    $hashAfter = (Get-FileHash -Algorithm SHA256 -Path $bundle.FullName).Hash.ToLowerInvariant()
    if ($hashBefore[$bundle.Name] -ne $hashAfter) {
        throw "build-bundles.mjs is not idempotent for $($bundle.Name): $($hashBefore[$bundle.Name]) != $hashAfter"
    }
    Write-Host "$($bundle.Name) sha256 $hashAfter (rebuild idempotent)"
}

Write-Host "== fixture self-test =="
Invoke-Capture -FilePath "node" -Arguments @("--test", "fixtures/unity-demo/assetbundles/test-fixture.mjs") -OutFile (Join-Path $rawDir "fixture-test.txt") | Out-Null

Write-Host "== adapter tests =="
Invoke-Capture -FilePath "node" -Arguments @("--test", "integrations/unity/scan-unityfs.test.mjs") -OutFile (Join-Path $rawDir "adapter-test.txt") | Out-Null

$tempPath = [System.IO.Path]::GetTempPath()
$leftoverTemp = @(Get-ChildItem -Path $tempPath -Directory -Filter "nrea-unityfs-test-*" -ErrorAction SilentlyContinue)
if ($leftoverTemp.Count -gt 0) {
    throw "adapter tests left temp directories behind: $($leftoverTemp.Name -join ', ')"
}

Write-Host "== adapter scan: fixture bundle directory (default gate high) =="
$dirJsonRel = "benchmarks/raw/unity-demo-assetbundle/adapter-dir-scan.json"
$dirJson = Join-Path $rawDir "adapter-dir-scan.json"
$dirExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/unity/scan-unityfs.mjs",
    "fixtures/unity-demo/assetbundles",
    "--json", $dirJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "adapter-dir-scan-output.txt") -AllowedExitCodes @(0)
if ($dirExit -ne 0) { throw "expected adapter dir scan exit code 0 at --fail-on high, got $dirExit" }

Write-Host "== adapter scan: fixture bundle directory (policy gate medium) =="
$gateJsonRel = "benchmarks/raw/unity-demo-assetbundle/adapter-gate-scan.json"
$gateJson = Join-Path $rawDir "adapter-gate-scan.json"
$gateExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/unity/scan-unityfs.mjs",
    "fixtures/unity-demo/assetbundles",
    "--json", $gateJsonRel,
    "--fail-on", "medium"
) -OutFile (Join-Path $rawDir "adapter-gate-scan-output.txt") -AllowedExitCodes @(1)
if ($gateExit -ne 1) { throw "expected adapter dir scan exit code 1 at --fail-on medium, got $gateExit" }

Write-Host "== adapter scan: single uncompressed fixture bundle =="
$singleJsonRel = "benchmarks/raw/unity-demo-assetbundle/adapter-single-uncompressed-scan.json"
$singleJson = Join-Path $rawDir "adapter-single-uncompressed-scan.json"
$singleExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/unity/scan-unityfs.mjs",
    "fixtures/unity-demo/assetbundles/pricing-uncompressed.bundle",
    "--json", $singleJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "adapter-single-uncompressed-scan-output.txt") -AllowedExitCodes @(0)
if ($singleExit -ne 0) { throw "expected single uncompressed bundle exit code 0, got $singleExit" }

Write-Host "== adapter scan: single LZ4-flagged fixture bundle (partial/uninspected) =="
$lz4JsonRel = "benchmarks/raw/unity-demo-assetbundle/adapter-single-lz4-scan.json"
$lz4Json = Join-Path $rawDir "adapter-single-lz4-scan.json"
$lz4Exit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/unity/scan-unityfs.mjs",
    "fixtures/unity-demo/assetbundles/lz4-compressed-info.bundle",
    "--json", $lz4JsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "adapter-single-lz4-scan-output.txt") -AllowedExitCodes @(0)
if ($lz4Exit -ne 0) { throw "expected single LZ4-flagged bundle exit code 0, got $lz4Exit" }

Write-Host "== nrea scan: fixture bundle directory =="
$coreJsonRel = "benchmarks/raw/unity-demo-assetbundle/scan-fixture.json"
$coreJson = Join-Path $rawDir "scan-fixture.json"
$coreExit = Invoke-Capture -FilePath $nrea -Arguments @(
    "scan", "fixtures/unity-demo/assetbundles", "--json", $coreJsonRel
) -OutFile (Join-Path $rawDir "core-scan-output.txt") -AllowedExitCodes @(0, 1)

Write-Host "== nrea report: HTML dashboard =="
& $nrea report --input $coreJsonRel --format html --output "benchmarks/results/unity-assetbundle-dashboard.html"
if ($LASTEXITCODE -ne 0) { throw "nrea report failed with exit code $LASTEXITCODE" }

Write-Host "== summary evidence =="
$dirReport = Get-Content $dirJson -Raw | ConvertFrom-Json
$gateReport = Get-Content $gateJson -Raw | ConvertFrom-Json
$singleReport = Get-Content $singleJson -Raw | ConvertFrom-Json
$lz4Report = Get-Content $lz4Json -Raw | ConvertFrom-Json
$coreReport = Get-Content $coreJson -Raw | ConvertFrom-Json
$adapterRuleCounts = [ordered]@{}
foreach ($finding in $dirReport.findings) {
    if (-not $adapterRuleCounts.Contains($finding.rule_id)) { $adapterRuleCounts[$finding.rule_id] = 0 }
    $adapterRuleCounts[$finding.rule_id] = [int]$adapterRuleCounts[$finding.rule_id] + 1
}
$coreRuleCounts = [ordered]@{}
foreach ($finding in $coreReport.findings) {
    if (-not $coreRuleCounts.Contains($finding.rule_id)) { $coreRuleCounts[$finding.rule_id] = 0 }
    $coreRuleCounts[$finding.rule_id] = [int]$coreRuleCounts[$finding.rule_id] + 1
}

$adapterTestText = Get-Content (Join-Path $rawDir "adapter-test.txt") -Raw
$fixtureTestText = Get-Content (Join-Path $rawDir "fixture-test.txt") -Raw
$adapterPass = [int]([regex]::Match($adapterTestText, 'pass\s+(\d+)').Groups[1].Value)
$adapterFail = [int]([regex]::Match($adapterTestText, 'fail\s+(\d+)').Groups[1].Value)
$fixturePass = [int]([regex]::Match($fixtureTestText, 'pass\s+(\d+)').Groups[1].Value)
$fixtureFail = [int]([regex]::Match($fixtureTestText, 'fail\s+(\d+)').Groups[1].Value)
if ($adapterFail -ne 0 -or $fixtureFail -ne 0) {
    throw "test failures recorded: adapter fail=$adapterFail fixture fail=$fixtureFail"
}

$fixtureBundles = @()
foreach ($bundle in Get-ChildItem -Path $fixtureDir -Filter "*.bundle" -File | Sort-Object Name) {
    $fixtureBundles += [ordered]@{
        file = $bundle.Name
        bytes = $bundle.Length
        sha256 = $hashBefore[$bundle.Name]
        rebuild_idempotent = ($hashBefore[$bundle.Name] -eq (Get-FileHash -Algorithm SHA256 -Path $bundle.FullName).Hash.ToLowerInvariant())
    }
}

$summary = [ordered]@{
    schema_version = "1.0"
    label = "MEASURED"
    note = "Synthetic UnityFS AssetBundle fixture; adapter is experimental; no real Unity Editor/runtime build output or real Unity asset was tested. Compressed/encrypted-flag fixtures are synthetic metadata variants, not real compression or encryption."
    generated_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    fixture_bundles = $fixtureBundles
    fixture_self_test = [ordered]@{ passed = $fixturePass; failed = $fixtureFail; file = "fixtures/unity-demo/assetbundles/test-fixture.mjs" }
    adapter_tests = [ordered]@{ passed = $adapterPass; failed = $adapterFail; file = "integrations/unity/scan-unityfs.test.mjs" }
    adapter_dir_scan = [ordered]@{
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
        findings_by_rule = $adapterRuleCounts
        gate = [ordered]@{ fail_on = "high"; exit_code = $dirExit }
    }
    adapter_dir_gate_medium = [ordered]@{
        findings_total = $gateReport.summary.total
        summary = $gateReport.summary
        gate = [ordered]@{ fail_on = "medium"; exit_code = $gateExit }
    }
    adapter_single_uncompressed = [ordered]@{
        target_kind = $singleReport.target_kind
        root_label = $singleReport.root_label
        format_version = $singleReport.bundles[0].format_version
        unity_version = $singleReport.bundles[0].unity_version
        unity_revision = $singleReport.bundles[0].unity_revision
        compression = $singleReport.bundles[0].compression
        encryption_status = $singleReport.bundles[0].encryption_status
        block_count = $singleReport.bundles[0].block_count
        node_count = $singleReport.bundles[0].node_count
        node_paths = $singleReport.bundles[0].node_paths
        findings_total = $singleReport.summary.total
        summary = $singleReport.summary
        gate = [ordered]@{ fail_on = "high"; exit_code = $singleExit }
    }
    adapter_single_lz4_partial = [ordered]@{
        target_kind = $lz4Report.target_kind
        root_label = $lz4Report.root_label
        format_version = $lz4Report.bundles[0].format_version
        compression = $lz4Report.bundles[0].compression
        blocks_info_readable = $lz4Report.bundles[0].blocks_info_readable
        complete = $lz4Report.bundles[0].complete
        limited_reasons = $lz4Report.bundles[0].limited_reasons
        findings_total = $lz4Report.summary.total
        summary = $lz4Report.summary
        gate = [ordered]@{ fail_on = "high"; exit_code = $lz4Exit }
    }
    core_scan_fixture_dir = [ordered]@{
        tool = $coreReport.tool.name
        version = $coreReport.tool.version
        profile = $coreReport.profile
        root_label = $coreReport.root_label
        files_scanned = $coreReport.files_scanned
        total_bytes = $coreReport.total_bytes
        findings_total = $coreReport.summary.total
        summary = $coreReport.summary
        findings_by_rule = $coreRuleCounts
        exit_code = $coreExit
    }
    temp_dirs = "none created by e2e; adapter parses UnityFS header/blocks-info metadata in memory; tests remove their temp dirs; leftover nrea-unityfs-test-* temp dirs after tests: 0"
}
$summaryPath = Join-Path $rawDir "summary.json"
[System.IO.File]::WriteAllText($summaryPath, (($summary | ConvertTo-Json -Depth 10) + "`n"), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "adapter dir findings: $($dirReport.summary.total) (high $($dirReport.summary.high), medium $($dirReport.summary.medium), info $($dirReport.summary.info))"
Write-Host "adapter single uncompressed findings: $($singleReport.summary.total) (medium $($singleReport.summary.medium))"
Write-Host "adapter single lz4 findings: $($lz4Report.summary.total) (info $($lz4Report.summary.info))"
Write-Host "adapter tests passed: $adapterPass (failed $adapterFail); fixture tests passed: $fixturePass (failed $fixtureFail)"
Write-Host "core findings on fixture dir: $($coreReport.summary.total) (high $($coreReport.summary.high), medium $($coreReport.summary.medium), low $($coreReport.summary.low))"

Write-Host "== raw evidence path hygiene =="
$userPathPattern = '(?i)C:[\\/]+Users[\\/]+(?!Public\b)[A-Za-z0-9._-]+[\\/]'
$anyDrivePath = '(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/]'
$evidenceFiles = @(Get-ChildItem -Path $rawDir -File) + @(Get-Item -Path $dashboard)
$badFiles = @()
foreach ($file in $evidenceFiles) {
    $content = Get-Content -Path $file.FullName -Raw
    if ($content -match $userPathPattern) { $badFiles += $file.Name }
    if ($content -match $anyDrivePath) { $badFiles += "$($file.Name) (drive path)" }
    if ($tempRoot -and $content.Contains($tempRoot)) { $badFiles += "$($file.Name) (temp path)" }
    if ($content.Contains($root)) { $badFiles += "$($file.Name) (repo path)" }
    if ([regex]::Matches($content, [regex]::Escape("<TEMP>")).Count -gt 20) { $badFiles += "$($file.Name) (garbled temp scrub)" }
}
if ($badFiles.Count -gt 0) {
    throw "evidence contains local absolute/temp paths: $($badFiles -join ', ')"
}
Write-Host "no absolute/temp/repo paths in evidence ($($evidenceFiles.Count) files)"
Write-Host "== unity assetbundle e2e done =="
