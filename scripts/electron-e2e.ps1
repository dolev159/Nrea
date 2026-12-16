# Electron/ASAR release-auditing e2e on the synthetic first-party fixture.
# Experimental adapter: builds resources/app.asar, runs fixture + adapter tests,
# runs the optional ASAR adapter on the fixture, extracts the archive to a temp
# tree, runs the real `nrea scan` + `nrea report` on that extracted tree, and
# writes raw evidence under benchmarks/raw/electron-demo/ plus
# benchmarks/results/electron-demo-dashboard.html. No Electron runtime is used.
# Usage (from repo root): powershell -ExecutionPolicy Bypass -File scripts/electron-e2e.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$rawDir = Join-Path $root "benchmarks\raw\electron-demo"
New-Item -ItemType Directory -Force -Path $rawDir | Out-Null
$resultsDir = Join-Path $root "benchmarks\results"
New-Item -ItemType Directory -Force -Path $resultsDir | Out-Null
$dashboard = Join-Path $resultsDir "electron-demo-dashboard.html"

$nrea = Join-Path $root "target\release\nrea.exe"
if (-not (Test-Path $nrea)) {
    Write-Host "== build nrea (release) =="
    & cargo build --release -p nrea-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
}

$asarModule = Join-Path $root "tools\electron-asar\node_modules\@electron\asar\lib\asar.js"
if (-not (Test-Path $asarModule)) {
    Write-Host "== install @electron/asar (npm ci --prefix tools/electron-asar) =="
    & npm ci --prefix tools/electron-asar --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) { throw "npm ci failed with exit code $LASTEXITCODE" }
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

Write-Host "== build fixture ASAR (idempotence check) =="
$buildScript = Join-Path $root "fixtures\electron-demo\build-asar.ps1"
& powershell -NoProfile -ExecutionPolicy Bypass -File $buildScript
if ($LASTEXITCODE -ne 0) { throw "build-asar.ps1 failed with exit code $LASTEXITCODE" }
$asarPath = Join-Path $root "fixtures\electron-demo\resources\app.asar"
$asarHash1 = (Get-FileHash -Algorithm SHA256 -Path $asarPath).Hash.ToLowerInvariant()
& powershell -NoProfile -ExecutionPolicy Bypass -File $buildScript | Out-Null
if ($LASTEXITCODE -ne 0) { throw "second build-asar.ps1 failed with exit code $LASTEXITCODE" }
$asarHash2 = (Get-FileHash -Algorithm SHA256 -Path $asarPath).Hash.ToLowerInvariant()
if ($asarHash1 -ne $asarHash2) { throw "build-asar.ps1 is not idempotent: $asarHash1 != $asarHash2" }
Write-Host "app.asar sha256 $asarHash1 (rebuild idempotent)"

Write-Host "== fixture tests =="
Invoke-Capture -FilePath "node" -Arguments @("--test", "fixtures/electron-demo/test-fixture.mjs") -OutFile (Join-Path $rawDir "fixture-test.txt") | Out-Null

Write-Host "== adapter tests =="
Invoke-Capture -FilePath "node" -Arguments @("--test", "integrations/electron/scan-asar.test.mjs") -OutFile (Join-Path $rawDir "adapter-test.txt") | Out-Null

Write-Host "== adapter scan: fixture release =="
$asarJsonRel = "benchmarks/raw/electron-demo/asar-scan.json"
$asarJson = Join-Path $rawDir "asar-scan.json"
$adapterExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/electron/scan-asar.mjs",
    "fixtures/electron-demo",
    "--json", $asarJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "adapter-scan-output.txt") -AllowedExitCodes @(1)
if ($adapterExit -ne 1) { throw "expected adapter policy gate exit code 1, got $adapterExit" }

$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("nrea-electron-e2e-" + [guid]::NewGuid().ToString("N"))
$extractedDir = Join-Path $tempRoot "electron-demo-extracted"
$coreExit = $null
try {
    New-Item -ItemType Directory -Force -Path $tempRoot | Out-Null
    Write-Host "== extract app.asar to temp tree =="
    & node "tools/electron-asar/asar-cli.mjs" extract "fixtures/electron-demo/resources/app.asar" $extractedDir
    if ($LASTEXITCODE -ne 0) { throw "asar extract failed with exit code $LASTEXITCODE" }

    Write-Host "== nrea scan: extracted temp tree =="
    $coreJsonRel = "benchmarks/raw/electron-demo/scan-extracted.json"
    $coreJson = Join-Path $rawDir "scan-extracted.json"
    $coreExit = Invoke-Capture -FilePath $nrea -Arguments @(
        "scan", $extractedDir, "--json", $coreJsonRel
    ) -OutFile (Join-Path $rawDir "core-scan-output.txt") -AllowedExitCodes @(0, 1)
    if ($coreExit -ne 1) { throw "expected nrea scan policy gate exit code 1 (high findings), got $coreExit" }

    Write-Host "== nrea report: HTML dashboard =="
    & $nrea report --input $coreJsonRel --format html --output "benchmarks/results/electron-demo-dashboard.html"
    if ($LASTEXITCODE -ne 0) { throw "nrea report failed with exit code $LASTEXITCODE" }
} finally {
    if (Test-Path $tempRoot) { Remove-Item -Recurse -Force $tempRoot }
}
if (Test-Path $tempRoot) { throw "temp extraction directory was not removed" }

Write-Host "== summary evidence =="
$asarReport = Get-Content $asarJson -Raw | ConvertFrom-Json
$coreReport = Get-Content (Join-Path $rawDir "scan-extracted.json") -Raw | ConvertFrom-Json
$adapterRuleCounts = [ordered]@{}
foreach ($finding in $asarReport.findings) {
    if (-not $adapterRuleCounts.Contains($finding.rule_id)) { $adapterRuleCounts[$finding.rule_id] = 0 }
    $adapterRuleCounts[$finding.rule_id] = [int]$adapterRuleCounts[$finding.rule_id] + 1
}
$coreRuleCounts = [ordered]@{}
foreach ($finding in $coreReport.findings) {
    if (-not $coreRuleCounts.Contains($finding.rule_id)) { $coreRuleCounts[$finding.rule_id] = 0 }
    $coreRuleCounts[$finding.rule_id] = [int]$coreRuleCounts[$finding.rule_id] + 1
}

$summary = [ordered]@{
    schema_version = "1.0"
    label = "MEASURED"
    note = "Synthetic Electron-style ASAR fixture; adapter is experimental; no real Electron app or runtime was tested."
    generated_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    fixture_archive = [ordered]@{
        path = "fixtures/electron-demo/resources/app.asar"
        bytes = (Get-Item $asarPath).Length
        sha256 = $asarHash1
        rebuild_idempotent = ($asarHash1 -eq $asarHash2)
    }
    adapter = [ordered]@{
        tool = $asarReport.tool.name
        version = $asarReport.tool.version
        experimental = $asarReport.experimental
        asar_module = $asarReport.asar_module
        archives_found = $asarReport.archives_found
        archives_scanned = $asarReport.archives_scanned
        entries_scanned = $asarReport.archives[0].entries_scanned
        text_files_scanned = $asarReport.archives[0].text.files_scanned
        text_bytes_scanned = $asarReport.archives[0].text.bytes_scanned
        findings_total = $asarReport.summary.total
        summary = $asarReport.summary
        findings_by_rule = $adapterRuleCounts
        gate = [ordered]@{ fail_on = "high"; exit_code = $adapterExit }
    }
    core_scan_extracted = [ordered]@{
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
    extraction = [ordered]@{
        method = "tools/electron-asar/asar-cli.mjs extract"
        temp_tree = "removed after run"
    }
}
$summaryPath = Join-Path $rawDir "summary.json"
[System.IO.File]::WriteAllText($summaryPath, (($summary | ConvertTo-Json -Depth 8) + "`n"), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "adapter findings: $($asarReport.summary.total) (high $($asarReport.summary.high), medium $($asarReport.summary.medium), info $($asarReport.summary.info))"
Write-Host "core findings on extracted tree: $($coreReport.summary.total) (high $($coreReport.summary.high), medium $($coreReport.summary.medium), low $($coreReport.summary.low))"

Write-Host "== raw evidence path hygiene =="
$userPathPattern = '(?i)C:[\\/]+Users[\\/]+(?!Public\b)[A-Za-z0-9._-]+[\\/]'
$anyDrivePath = '(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/]'
$evidenceFiles = @(Get-ChildItem -Path $rawDir -File) + @(Get-Item -Path $dashboard)
$badFiles = @()
foreach ($file in $evidenceFiles) {
    $content = Get-Content -Path $file.FullName -Raw
    if ($content -match $userPathPattern) { $badFiles += $file.Name }
    if ($content -match $anyDrivePath) { $badFiles += "$($file.Name) (drive path)" }
    if ($content.Contains($tempRoot)) { $badFiles += "$($file.Name) (temp path)" }
    if ($content.Contains($root)) { $badFiles += "$($file.Name) (repo path)" }
    if ([regex]::Matches($content, [regex]::Escape("<TEMP>")).Count -gt 20) { $badFiles += "$($file.Name) (garbled temp scrub)" }
}
if ($badFiles.Count -gt 0) {
    throw "evidence contains local absolute/temp paths: $($badFiles -join ', ')"
}
Write-Host "no absolute/temp/repo paths in evidence ($($evidenceFiles.Count) files)"
Write-Host "== electron e2e done =="
