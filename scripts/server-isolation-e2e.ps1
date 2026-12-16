# Server-isolation reference demo e2e: runs the Node test suite, scans the thin
# client vs the insecure combined-client example with nrea scan, and writes raw
# evidence under benchmarks/raw/server-isolation-demo/.
# Usage (from repo root): powershell -ExecutionPolicy Bypass -File scripts/server-isolation-e2e.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$rawDir = Join-Path $root "benchmarks\raw\server-isolation-demo"
New-Item -ItemType Directory -Force -Path $rawDir | Out-Null

$nrea = Join-Path $root "target\release\nrea.exe"
if (-not (Test-Path $nrea)) {
    Write-Host "== build nrea (release) =="
    & cargo build --release -p nrea-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
}

function Invoke-NreaChecked {
    param([string[]]$NreaArgs)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $nrea @NreaArgs 2>&1 | ForEach-Object { Write-Host "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($code -ne 0) { throw "nrea $($NreaArgs -join ' ') failed with exit code $code" }
}

Write-Host "== node --test fixtures/server-isolation-demo/test.mjs =="
$testOut = Join-Path $rawDir "test-output.txt"
$prev = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$testOutput = & node --test "fixtures\server-isolation-demo\test.mjs" 2>&1
$testCode = $LASTEXITCODE
$ErrorActionPreference = $prev
$testOutput | Set-Content -Path $testOut -Encoding utf8
$testOutput | ForEach-Object { Write-Host "$_" }
if ($testCode -ne 0) { throw "node --test failed with exit code $testCode" }

Write-Host "== nrea scan: thin client =="
$clientJson = Join-Path $rawDir "scan-client.json"
$clientHtml = Join-Path $rawDir "scan-client-dashboard.html"
Invoke-NreaChecked -NreaArgs @("scan", "fixtures\server-isolation-demo\client", "--json", $clientJson)
Invoke-NreaChecked -NreaArgs @("report", "--input", $clientJson, "--format", "html", "--output", $clientHtml)

Write-Host "== nrea scan: insecure combined-client example =="
$insecureJson = Join-Path $rawDir "scan-client-insecure-example.json"
Invoke-NreaChecked -NreaArgs @("scan", "fixtures\server-isolation-demo\client-insecure-example", "--json", $insecureJson)

$clientReport = Get-Content $clientJson -Raw | ConvertFrom-Json
$insecureReport = Get-Content $insecureJson -Raw | ConvertFrom-Json
$clientArch = @($clientReport.findings | Where-Object { $_.rule_id -eq "NREA-ARCH-001" })
$insecureArch = @($insecureReport.findings | Where-Object { $_.rule_id -eq "NREA-ARCH-001" })
Write-Host "thin client NREA-ARCH-001 findings: $($clientArch.Count)"
Write-Host "insecure example NREA-ARCH-001 findings: $($insecureArch.Count)"
if ($clientArch.Count -ne 0) {
    throw "expected 0 NREA-ARCH-001 findings in thin client, got $($clientArch.Count)"
}
if ($insecureArch.Count -lt 1) {
    throw "expected at least 1 NREA-ARCH-001 finding in insecure example, got $($insecureArch.Count)"
}

Write-Host "== raw evidence path hygiene =="
$userPathPattern = '(?i)C:[\\/]+Users[\\/]+(?!Public\b)[A-Za-z0-9._-]+[\\/]'
$anyDrivePath = '(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/]'
$badFiles = @()
Get-ChildItem -Path $rawDir -File | ForEach-Object {
    $content = Get-Content -Path $_.FullName -Raw
    if ($content -match $userPathPattern) { $badFiles += $_.Name }
    if ($content -match $anyDrivePath) { $badFiles += "$($_.Name) (drive path)" }
    if ($content.Contains($root)) { $badFiles += "$($_.Name) (repo path)" }
    if ($env:TEMP -and $content.Contains($env:TEMP)) { $badFiles += "$($_.Name) (temp path)" }
}
if ($badFiles.Count -gt 0) {
    throw "raw evidence contains local absolute/temp/user paths: $($badFiles -join ', ')"
}
Write-Host "no local absolute/user/temp paths in raw evidence ($((Get-ChildItem -Path $rawDir -File).Count) files)"
Write-Host "== server-isolation e2e done =="
