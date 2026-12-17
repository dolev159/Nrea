# Unity Addressables release-artifact auditing e2e on the synthetic first-party fixture.
# Experimental adapter: runs the adapter tests, scans the synthetic clean and leaky
# fixtures under fixtures/unity-demo/addressables/ with --json evidence, checks the
# policy gate exit codes at --fail-on high, and writes raw evidence under
# benchmarks/raw/unity-addressables-demo/.
# No Unity Editor, Unity runtime, real Addressables build or real Unity asset is used.
# The adapter inspects only the first-party synthetic fixture files in memory and writes
# only the explicit --json reports. Adapter tests create and remove their own
# nrea-addressables-test-* temp directories. This script creates no temp files itself.
# Usage (from repo root): powershell -ExecutionPolicy Bypass -File scripts/unity-addressables-e2e.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$rawDir = Join-Path $root "benchmarks\raw\unity-addressables-demo"
New-Item -ItemType Directory -Force -Path $rawDir | Out-Null
$tempRoot = $null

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

function Get-RuleCounts {
    param($Report)
    $counts = [ordered]@{}
    foreach ($finding in @($Report.findings)) {
        if (-not $counts.Contains($finding.rule_id)) { $counts[$finding.rule_id] = 0 }
        $counts[$finding.rule_id] = [int]$counts[$finding.rule_id] + 1
    }
    return $counts
}

Write-Host "== adapter tests =="
Invoke-Capture -FilePath "node" -Arguments @("--test", "integrations/unity/scan-addressables.test.mjs") -OutFile (Join-Path $rawDir "adapter-test.txt") | Out-Null

$tempPath = [System.IO.Path]::GetTempPath()
$leftoverTestTemp = @(Get-ChildItem -Path $tempPath -Directory -Filter "nrea-addressables-test-*" -ErrorAction SilentlyContinue)
if ($leftoverTestTemp.Count -gt 0) {
    throw "adapter tests left temp directories behind: $($leftoverTestTemp.Name -join ', ')"
}

Write-Host "== adapter scan: clean fixture directory (gate high) =="
$cleanJsonRel = "benchmarks/raw/unity-addressables-demo/clean-scan.json"
$cleanJson = Join-Path $rawDir "clean-scan.json"
$cleanExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/unity/scan-addressables.mjs",
    "fixtures/unity-demo/addressables/clean",
    "--json", $cleanJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "clean-scan-output.txt") -AllowedExitCodes @(0)
if ($cleanExit -ne 0) { throw "expected clean fixture scan exit code 0 at --fail-on high, got $cleanExit" }

Write-Host "== adapter scan: leaky fixture directory (gate high) =="
$leakyJsonRel = "benchmarks/raw/unity-addressables-demo/leaky-scan.json"
$leakyJson = Join-Path $rawDir "leaky-scan.json"
$leakyExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/unity/scan-addressables.mjs",
    "fixtures/unity-demo/addressables/leaky",
    "--json", $leakyJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "leaky-scan-output.txt") -AllowedExitCodes @(1)
if ($leakyExit -ne 1) { throw "expected leaky fixture scan exit code 1 at --fail-on high, got $leakyExit" }

Write-Host "== summary evidence =="
$cleanReport = Get-Content $cleanJson -Raw | ConvertFrom-Json
$leakyReport = Get-Content $leakyJson -Raw | ConvertFrom-Json

$adapterTestText = Get-Content (Join-Path $rawDir "adapter-test.txt") -Raw
$adapterPass = [int]([regex]::Match($adapterTestText, 'pass\s+(\d+)').Groups[1].Value)
$adapterFail = [int]([regex]::Match($adapterTestText, 'fail\s+(\d+)').Groups[1].Value)
if ($adapterFail -ne 0) {
    throw "test failures recorded: adapter fail=$adapterFail"
}

$summary = [ordered]@{
    schema_version = "1.0"
    label = "MEASURED"
    note = "Synthetic Unity Addressables release-artifact fixture only; adapter is experimental and has not been validated against a real Unity Addressables build, Unity Editor or Unity runtime. Fixture files are first-party synthetic data; local build paths and secret-like markers in the leaky fixture are synthetic demo strings."
    generated_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    adapter_tests = [ordered]@{
        passed = $adapterPass
        failed = $adapterFail
        file = "integrations/unity/scan-addressables.test.mjs"
    }
    adapter_clean_scan = [ordered]@{
        tool = $cleanReport.tool.name
        version = $cleanReport.tool.version
        experimental = $cleanReport.experimental
        validation_scope = $cleanReport.validation_scope
        root_label = $cleanReport.root_label
        target_kind = $cleanReport.target_kind
        scan_complete = $cleanReport.scan_complete
        files_found = $cleanReport.files_found
        files_scanned = $cleanReport.files_scanned
        artifacts_found = $cleanReport.artifacts_found
        artifacts_scanned = $cleanReport.artifacts_scanned
        local_paths_total = $cleanReport.local_paths_total
        remote_urls_total = $cleanReport.remote_urls_total
        load_path_config_total = $cleanReport.load_path_config_total
        secret_like_total = $cleanReport.secret_like_total
        findings_total = $cleanReport.summary.total
        summary = $cleanReport.summary
        findings_by_rule = (Get-RuleCounts $cleanReport)
        gate = [ordered]@{ fail_on = "high"; exit_code = $cleanExit }
    }
    adapter_leaky_scan = [ordered]@{
        tool = $leakyReport.tool.name
        version = $leakyReport.tool.version
        experimental = $leakyReport.experimental
        validation_scope = $leakyReport.validation_scope
        root_label = $leakyReport.root_label
        target_kind = $leakyReport.target_kind
        scan_complete = $leakyReport.scan_complete
        files_found = $leakyReport.files_found
        files_scanned = $leakyReport.files_scanned
        artifacts_found = $leakyReport.artifacts_found
        artifacts_scanned = $leakyReport.artifacts_scanned
        local_paths_total = $leakyReport.local_paths_total
        remote_urls_total = $leakyReport.remote_urls_total
        load_path_config_total = $leakyReport.load_path_config_total
        secret_like_total = $leakyReport.secret_like_total
        findings_total = $leakyReport.summary.total
        summary = $leakyReport.summary
        findings_by_rule = (Get-RuleCounts $leakyReport)
        gate = [ordered]@{ fail_on = "high"; exit_code = $leakyExit }
    }
    temp_dirs = "this e2e creates no temp files; adapter tests create and remove their nrea-addressables-test-* temp dirs; leftover nrea-addressables-test-* after tests: 0"
}
$summaryPath = Join-Path $rawDir "summary.json"
[System.IO.File]::WriteAllText($summaryPath, (($summary | ConvertTo-Json -Depth 12) + "`n"), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "adapter clean findings: $($cleanReport.summary.total) (critical $($cleanReport.summary.critical), high $($cleanReport.summary.high), medium $($cleanReport.summary.medium), low $($cleanReport.summary.low), info $($cleanReport.summary.info)); exit $cleanExit"
Write-Host "adapter leaky findings: $($leakyReport.summary.total) (critical $($leakyReport.summary.critical), high $($leakyReport.summary.high), medium $($leakyReport.summary.medium), low $($leakyReport.summary.low), info $($leakyReport.summary.info)); exit $leakyExit"
Write-Host "adapter tests passed: $adapterPass (failed $adapterFail)"

Write-Host "== raw evidence path hygiene =="
$userPathPattern = '(?i)C:[\\/]+Users[\\/]+(?!Public\b)[A-Za-z0-9._-]+[\\/]'
$anyDrivePath = '(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/]'
$evidenceFiles = @(Get-ChildItem -Path $rawDir -File | Sort-Object Name)
$badFiles = @()
foreach ($file in $evidenceFiles) {
    $content = Get-Content -Path $file.FullName -Raw
    if ($content -match $userPathPattern) { $badFiles += $file.Name }
    if ($content -match $anyDrivePath) { $badFiles += "$($file.Name) (drive path)" }
    if ($tempRoot -and $content.Contains($tempRoot)) { $badFiles += "$($file.Name) (temp path)" }
    if ($content.Contains($root)) { $badFiles += "$($file.Name) (repo path)" }
    if ($content.Contains($tempPath.TrimEnd('\', '/'))) { $badFiles += "$($file.Name) (system temp path)" }
    if ([regex]::Matches($content, [regex]::Escape("<TEMP>")).Count -gt 20) { $badFiles += "$($file.Name) (garbled temp scrub)" }
}
if ($badFiles.Count -gt 0) {
    throw "evidence contains local absolute/temp/repo paths: $($badFiles -join ', ')"
}
Write-Host "no absolute/temp/repo paths in evidence ($($evidenceFiles.Count) files)"
Write-Host "== unity addressables e2e done =="
