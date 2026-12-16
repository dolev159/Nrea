# iOS IPA release-auditing e2e on the synthetic first-party fixture.
# Experimental adapter: builds the synthetic nrea-ios-demo.ipa (idempotence
# check), runs fixture + adapter tests, runs the optional iOS IPA adapter on
# the fixture release directory and on the single .ipa, runs the real
# `nrea scan` + `nrea report` on the fixture release directory, and writes raw
# evidence under benchmarks/raw/ios-demo/ plus
# benchmarks/results/ios-demo-dashboard.html.
# No Xcode, codesign, simulator, or device is used. The adapter parses the ZIP,
# XML/binary plists and provisioning profile in memory, so no temp extraction
# tree is needed.
# Usage (from repo root): powershell -ExecutionPolicy Bypass -File scripts/ios-e2e.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$rawDir = Join-Path $root "benchmarks\raw\ios-demo"
New-Item -ItemType Directory -Force -Path $rawDir | Out-Null
$resultsDir = Join-Path $root "benchmarks\results"
New-Item -ItemType Directory -Force -Path $resultsDir | Out-Null
$dashboard = Join-Path $resultsDir "ios-demo-dashboard.html"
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

Write-Host "== build fixture IPA (idempotence check) =="
$buildScript = "fixtures/ios-demo/build-ipa.mjs"
& node $buildScript
if ($LASTEXITCODE -ne 0) { throw "build-ipa.mjs failed with exit code $LASTEXITCODE" }
$ipaPath = Join-Path $root "fixtures\ios-demo\release\nrea-ios-demo.ipa"
$ipaHash1 = (Get-FileHash -Algorithm SHA256 -Path $ipaPath).Hash.ToLowerInvariant()
& node $buildScript | Out-Null
if ($LASTEXITCODE -ne 0) { throw "second build-ipa.mjs failed with exit code $LASTEXITCODE" }
$ipaHash2 = (Get-FileHash -Algorithm SHA256 -Path $ipaPath).Hash.ToLowerInvariant()
if ($ipaHash1 -ne $ipaHash2) { throw "build-ipa.mjs is not idempotent: $ipaHash1 != $ipaHash2" }
Write-Host "nrea-ios-demo.ipa sha256 $ipaHash1 (rebuild idempotent)"

Write-Host "== fixture tests =="
Invoke-Capture -FilePath "node" -Arguments @("--test", "fixtures/ios-demo/test-fixture.mjs") -OutFile (Join-Path $rawDir "fixture-test.txt") | Out-Null

Write-Host "== adapter tests =="
Invoke-Capture -FilePath "node" -Arguments @("--test", "integrations/ios/scan-ipa.test.mjs") -OutFile (Join-Path $rawDir "adapter-test.txt") | Out-Null

$tempPath = [System.IO.Path]::GetTempPath()
$leftoverTemp = @(Get-ChildItem -Path $tempPath -Directory -Filter "nrea-ios-test-*" -ErrorAction SilentlyContinue)
if ($leftoverTemp.Count -gt 0) {
    throw "adapter tests left temp directories behind: $($leftoverTemp.Name -join ', ')"
}

Write-Host "== adapter scan: fixture release directory =="
$ipaJsonRel = "benchmarks/raw/ios-demo/ipa-scan.json"
$ipaJson = Join-Path $rawDir "ipa-scan.json"
$adapterExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/ios/scan-ipa.mjs",
    "fixtures/ios-demo/release",
    "--json", $ipaJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "adapter-scan-output.txt") -AllowedExitCodes @(1)
if ($adapterExit -ne 1) { throw "expected adapter policy gate exit code 1, got $adapterExit" }

Write-Host "== adapter scan: single fixture .ipa =="
$singleJsonRel = "benchmarks/raw/ios-demo/ipa-single-scan.json"
$singleJson = Join-Path $rawDir "ipa-single-scan.json"
$singleExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/ios/scan-ipa.mjs",
    "fixtures/ios-demo/release/nrea-ios-demo.ipa",
    "--json", $singleJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "adapter-single-scan-output.txt") -AllowedExitCodes @(1)
if ($singleExit -ne 1) { throw "expected single-ipa adapter policy gate exit code 1, got $singleExit" }

Write-Host "== nrea scan: fixture release directory =="
$coreJsonRel = "benchmarks/raw/ios-demo/scan-fixture.json"
$coreJson = Join-Path $rawDir "scan-fixture.json"
$coreExit = Invoke-Capture -FilePath $nrea -Arguments @(
    "scan", "fixtures/ios-demo/release", "--json", $coreJsonRel
) -OutFile (Join-Path $rawDir "core-scan-output.txt") -AllowedExitCodes @(0, 1)

Write-Host "== nrea report: HTML dashboard =="
& $nrea report --input $coreJsonRel --format html --output "benchmarks/results/ios-demo-dashboard.html"
if ($LASTEXITCODE -ne 0) { throw "nrea report failed with exit code $LASTEXITCODE" }

Write-Host "== summary evidence =="
$ipaReport = Get-Content $ipaJson -Raw | ConvertFrom-Json
$singleReport = Get-Content $singleJson -Raw | ConvertFrom-Json
$coreReport = Get-Content $coreJson -Raw | ConvertFrom-Json
$adapterRuleCounts = [ordered]@{}
foreach ($finding in $ipaReport.findings) {
    if (-not $adapterRuleCounts.Contains($finding.rule_id)) { $adapterRuleCounts[$finding.rule_id] = 0 }
    $adapterRuleCounts[$finding.rule_id] = [int]$adapterRuleCounts[$finding.rule_id] + 1
}
$coreRuleCounts = [ordered]@{}
foreach ($finding in $coreReport.findings) {
    if (-not $coreRuleCounts.Contains($finding.rule_id)) { $coreRuleCounts[$finding.rule_id] = 0 }
    $coreRuleCounts[$finding.rule_id] = [int]$coreRuleCounts[$finding.rule_id] + 1
}

$fixtureArchive = $ipaReport.archives[0]
$summary = [ordered]@{
    schema_version = "1.0"
    label = "MEASURED"
    note = "Synthetic iOS-style IPA fixture; adapter is experimental; no real Xcode/codesign build, real IPA, provisioning profile or device was tested."
    generated_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    fixture_archive = [ordered]@{
        path = "fixtures/ios-demo/release/nrea-ios-demo.ipa"
        bytes = (Get-Item $ipaPath).Length
        sha256 = $ipaHash1
        rebuild_idempotent = ($ipaHash1 -eq $ipaHash2)
        entries_total = $fixtureArchive.entries_total
        entries_scanned = $fixtureArchive.entries_scanned
        entries_uninspected = $fixtureArchive.entries_uninspected
        entries_read_errors = $fixtureArchive.entries_read_errors
        app_bundle = $fixtureArchive.app_bundle.name
        info_plist_format = $fixtureArchive.info_plist.format
        info_plist_parsed = $fixtureArchive.info_plist.parsed
        provisioning_profiles = $fixtureArchive.provisioning_profiles.Count
        provisioning_parsed = $fixtureArchive.provisioning_profiles[0].parsed
        frameworks = $fixtureArchive.frameworks.count
        plugins = $fixtureArchive.plugins.count
        binaries = $fixtureArchive.binaries.count
        binaries_inspected = $fixtureArchive.binaries.inspected
        macho_magic_verified = $fixtureArchive.binaries.macho_magic
        text_files_scanned = $fixtureArchive.text.files_scanned
        text_bytes_scanned = $fixtureArchive.text.bytes_scanned
    }
    adapter_release_dir = [ordered]@{
        tool = $ipaReport.tool.name
        version = $ipaReport.tool.version
        experimental = $ipaReport.experimental
        root_label = $ipaReport.root_label
        target_kind = $ipaReport.target_kind
        archives_found = $ipaReport.archives_found
        archives_scanned = $ipaReport.archives_scanned
        findings_total = $ipaReport.summary.total
        summary = $ipaReport.summary
        findings_by_rule = $adapterRuleCounts
        gate = [ordered]@{ fail_on = "high"; exit_code = $adapterExit }
    }
    adapter_single_ipa = [ordered]@{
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
    temp_dirs = "none created by e2e; adapter parses ZIP/plists in memory; tests remove their temp dirs; leftover nrea-ios-test-* temp dirs after tests: 0"
}
$summaryPath = Join-Path $rawDir "summary.json"
[System.IO.File]::WriteAllText($summaryPath, (($summary | ConvertTo-Json -Depth 8) + "`n"), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "adapter release-dir findings: $($ipaReport.summary.total) (high $($ipaReport.summary.high), medium $($ipaReport.summary.medium), info $($ipaReport.summary.info))"
Write-Host "adapter single-ipa findings: $($singleReport.summary.total) (high $($singleReport.summary.high), medium $($singleReport.summary.medium), info $($singleReport.summary.info))"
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
Write-Host "== ios e2e done =="
