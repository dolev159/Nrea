# Android APK release-auditing e2e on the synthetic first-party fixture.
# Experimental adapter: builds the synthetic nrea-android-demo.apk (idempotence
# check), runs fixture + adapter + DEX tests, runs the optional Android APK
# adapter on the fixture release directory and on the single .apk, runs the real
# `nrea scan` + `nrea report` on the fixture release directory, and writes raw
# evidence under benchmarks/raw/android-demo/ plus
# benchmarks/results/android-demo-dashboard.html.
# No Android SDK, emulator, or runtime is used. The adapter parses the ZIP,
# AXML and DEX metadata in memory, so no temp extraction tree is needed.
# Usage (from repo root): powershell -ExecutionPolicy Bypass -File scripts/android-e2e.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$rawDir = Join-Path $root "benchmarks\raw\android-demo"
New-Item -ItemType Directory -Force -Path $rawDir | Out-Null
$resultsDir = Join-Path $root "benchmarks\results"
New-Item -ItemType Directory -Force -Path $resultsDir | Out-Null
$dashboard = Join-Path $resultsDir "android-demo-dashboard.html"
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

Write-Host "== build fixture APK (idempotence check) =="
$buildScript = "fixtures/android-demo/build-apk.mjs"
& node $buildScript
if ($LASTEXITCODE -ne 0) { throw "build-apk.mjs failed with exit code $LASTEXITCODE" }
$apkPath = Join-Path $root "fixtures\android-demo\release\nrea-android-demo.apk"
$apkHash1 = (Get-FileHash -Algorithm SHA256 -Path $apkPath).Hash.ToLowerInvariant()
& node $buildScript | Out-Null
if ($LASTEXITCODE -ne 0) { throw "second build-apk.mjs failed with exit code $LASTEXITCODE" }
$apkHash2 = (Get-FileHash -Algorithm SHA256 -Path $apkPath).Hash.ToLowerInvariant()
if ($apkHash1 -ne $apkHash2) { throw "build-apk.mjs is not idempotent: $apkHash1 != $apkHash2" }
Write-Host "nrea-android-demo.apk sha256 $apkHash1 (rebuild idempotent)"

Write-Host "== fixture tests =="
Invoke-Capture -FilePath "node" -Arguments @("--test", "fixtures/android-demo/test-fixture.mjs") -OutFile (Join-Path $rawDir "fixture-test.txt") | Out-Null

Write-Host "== adapter tests =="
Invoke-Capture -FilePath "node" -Arguments @("--test", "integrations/android/scan-apk.test.mjs") -OutFile (Join-Path $rawDir "adapter-test.txt") | Out-Null

Write-Host "== DEX parser and adapter integration tests =="
Invoke-Capture -FilePath "node" -Arguments @("--test", "integrations/android/scan-dex.test.mjs") -OutFile (Join-Path $rawDir "dex-test.txt") | Out-Null

Write-Host "== adapter scan: fixture release directory =="
$apkJsonRel = "benchmarks/raw/android-demo/apk-scan.json"
$apkJson = Join-Path $rawDir "apk-scan.json"
$adapterExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/android/scan-apk.mjs",
    "fixtures/android-demo/release",
    "--json", $apkJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "adapter-scan-output.txt") -AllowedExitCodes @(1)
if ($adapterExit -ne 1) { throw "expected adapter policy gate exit code 1, got $adapterExit" }

Write-Host "== adapter scan: single fixture .apk =="
$singleJsonRel = "benchmarks/raw/android-demo/apk-single-scan.json"
$singleJson = Join-Path $rawDir "apk-single-scan.json"
$singleExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/android/scan-apk.mjs",
    "fixtures/android-demo/release/nrea-android-demo.apk",
    "--json", $singleJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "adapter-single-scan-output.txt") -AllowedExitCodes @(1)
if ($singleExit -ne 1) { throw "expected single-apk adapter policy gate exit code 1, got $singleExit" }

Write-Host "== nrea scan: fixture release directory =="
$coreJsonRel = "benchmarks/raw/android-demo/scan-fixture.json"
$coreJson = Join-Path $rawDir "scan-fixture.json"
$coreExit = Invoke-Capture -FilePath $nrea -Arguments @(
    "scan", "fixtures/android-demo/release", "--json", $coreJsonRel
) -OutFile (Join-Path $rawDir "core-scan-output.txt") -AllowedExitCodes @(0, 1)

Write-Host "== nrea report: HTML dashboard =="
& $nrea report --input $coreJsonRel --format html --output "benchmarks/results/android-demo-dashboard.html"
if ($LASTEXITCODE -ne 0) { throw "nrea report failed with exit code $LASTEXITCODE" }

Write-Host "== summary evidence =="
$apkReport = Get-Content $apkJson -Raw | ConvertFrom-Json
$singleReport = Get-Content $singleJson -Raw | ConvertFrom-Json
$coreReport = Get-Content $coreJson -Raw | ConvertFrom-Json
$adapterRuleCounts = [ordered]@{}
foreach ($finding in $apkReport.findings) {
    if (-not $adapterRuleCounts.Contains($finding.rule_id)) { $adapterRuleCounts[$finding.rule_id] = 0 }
    $adapterRuleCounts[$finding.rule_id] = [int]$adapterRuleCounts[$finding.rule_id] + 1
}
$coreRuleCounts = [ordered]@{}
foreach ($finding in $coreReport.findings) {
    if (-not $coreRuleCounts.Contains($finding.rule_id)) { $coreRuleCounts[$finding.rule_id] = 0 }
    $coreRuleCounts[$finding.rule_id] = [int]$coreRuleCounts[$finding.rule_id] + 1
}

function Get-TestPassCount {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return $null }
    $text = Get-Content -Path $Path -Raw
    $match = [regex]::Match($text, '(?m)\bpass\s+(\d+)\s*$')
    if ($match.Success) { return [int]$match.Groups[1].Value }
    return $null
}

$dexRecord = $apkReport.archives[0].dex
$dexFilesSummary = @($dexRecord.files | ForEach-Object {
    [ordered]@{
        path = $_.path
        bytes = $_.bytes
        parsed = $_.parsed
        error = $_.error
        version = $_.version
        file_size = $_.file_size
        checksum_valid = $_.checksum_valid
        signature_valid = $_.signature_valid
        map_list_entries = $_.map_list_entries
        string_count = $_.string_count
        strings_scanned = $_.strings_scanned
        strings_skipped_oversized = $_.strings_skipped_oversized
        type_count = $_.type_count
        class_count = $_.class_count
        method_count = $_.method_count
        methods_with_code = $_.methods_with_code
        methods_with_debug_info = $_.methods_with_debug_info
        source_file_classes = $_.source_file_classes
        source_files = @($_.source_files)
        absolute_path_count = $_.absolute_path_count
        absolute_paths = @($_.absolute_paths)
        kotlin_metadata = $_.kotlin_metadata
        complete = $_.complete
    }
})

$summary = [ordered]@{
    schema_version = "1.0"
    label = "MEASURED"
    note = "Synthetic Android-style APK fixture; adapter is experimental; no real Android SDK/Gradle build, real APK/AAB or device was tested. DEX inspection is bounded metadata/string analysis only (no disassembly, decompilation, execution or rewriting)."
    generated_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    fixture_archive = [ordered]@{
        path = "fixtures/android-demo/release/nrea-android-demo.apk"
        bytes = (Get-Item $apkPath).Length
        sha256 = $apkHash1
        rebuild_idempotent = ($apkHash1 -eq $apkHash2)
        entries_total = $apkReport.archives[0].entries_total
        entries_scanned = $apkReport.archives[0].entries_scanned
        entries_uninspected = $apkReport.archives[0].entries_uninspected
        entries_read_errors = $apkReport.archives[0].entries_read_errors
        manifest_format = $apkReport.archives[0].manifest.format
        manifest_parsed = $apkReport.archives[0].manifest.parsed
        native_libs = $apkReport.archives[0].native_libs.count
        text_files_scanned = $apkReport.archives[0].text.files_scanned
        text_bytes_scanned = $apkReport.archives[0].text.bytes_scanned
        dex_files_total = $dexRecord.files_total
        dex_files_scanned = $dexRecord.files_scanned
    }
    dex_metadata = [ordered]@{
        present = $dexRecord.present
        multi_dex = $dexRecord.multi_dex
        files_total = $dexRecord.files_total
        files_scanned = $dexRecord.files_scanned
        files_uninspected = $dexRecord.files_uninspected
        files_truncated = $dexRecord.files_truncated
        parse_errors = $dexRecord.parse_errors
        classes = $dexRecord.classes
        methods = $dexRecord.methods
        methods_with_code = $dexRecord.methods_with_code
        methods_with_debug_info = $dexRecord.methods_with_debug_info
        source_file_classes = $dexRecord.source_file_classes
        absolute_path_count = $dexRecord.absolute_path_count
        kotlin_metadata_files = $dexRecord.kotlin_metadata_files
        files = $dexFilesSummary
    }
    tests = [ordered]@{
        fixture_passed = (Get-TestPassCount (Join-Path $rawDir "fixture-test.txt"))
        adapter_passed = (Get-TestPassCount (Join-Path $rawDir "adapter-test.txt"))
        dex_passed = (Get-TestPassCount (Join-Path $rawDir "dex-test.txt"))
    }
    capabilities = @($apkReport.capabilities | ForEach-Object {
        [ordered]@{ id = $_.id; name = $_.name; status = $_.status }
    })
    adapter_release_dir = [ordered]@{
        tool = $apkReport.tool.name
        version = $apkReport.tool.version
        experimental = $apkReport.experimental
        root_label = $apkReport.root_label
        target_kind = $apkReport.target_kind
        archives_found = $apkReport.archives_found
        archives_scanned = $apkReport.archives_scanned
        findings_total = $apkReport.summary.total
        summary = $apkReport.summary
        findings_by_rule = $adapterRuleCounts
        gate = [ordered]@{ fail_on = "high"; exit_code = $adapterExit }
    }
    adapter_single_apk = [ordered]@{
        target_kind = $singleReport.target_kind
        root_label = $singleReport.root_label
        entries_scanned = $singleReport.archives[0].entries_scanned
        findings_total = $singleReport.summary.total
        summary = $singleReport.summary
        gate = [ordered]@{ fail_on = "high"; exit_code = $singleExit }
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
    temp_dirs = "none created by e2e; adapter parses ZIP, AXML and DEX metadata in memory; tests remove their temp dirs"
}
$summaryPath = Join-Path $rawDir "summary.json"
[System.IO.File]::WriteAllText($summaryPath, (($summary | ConvertTo-Json -Depth 8) + "`n"), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "adapter release-dir findings: $($apkReport.summary.total) (high $($apkReport.summary.high), medium $($apkReport.summary.medium), low $($apkReport.summary.low), info $($apkReport.summary.info))"
Write-Host "adapter single-apk findings: $($singleReport.summary.total) (high $($singleReport.summary.high), medium $($singleReport.summary.medium), low $($singleReport.summary.low), info $($singleReport.summary.info))"
Write-Host "DEX metadata: $($dexRecord.files_scanned)/$($dexRecord.files_total) files parsed, multi_dex=$($dexRecord.multi_dex), debug_methods=$($dexRecord.methods_with_debug_info), source_file_classes=$($dexRecord.source_file_classes), absolute_path_count=$($dexRecord.absolute_path_count), parse_errors=$($dexRecord.parse_errors)"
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
Write-Host "== android e2e done =="
