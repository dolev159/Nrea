# Tauri v2 release-auditing e2e on the synthetic first-party fixture.
# Experimental adapter: runs fixture self-tests, adapter tests, the adapter on
# the insecure and hardened synthetic fixture trees, copies both trees to a
# temporary directory, runs the real `nrea scan` + `nrea report` on the copies,
# and writes raw evidence under benchmarks/raw/tauri-demo/ plus
# benchmarks/results/tauri-demo-dashboard.html. No real Tauri CLI build, Rust
# toolchain, updater signing, binary, or Tauri runtime is used.
# Usage (from repo root): powershell -ExecutionPolicy Bypass -File scripts/tauri-e2e.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$rawDir = Join-Path $root "benchmarks\raw\tauri-demo"
New-Item -ItemType Directory -Force -Path $rawDir | Out-Null
Get-ChildItem -Path $rawDir -File -ErrorAction SilentlyContinue | Remove-Item -Force
$resultsDir = Join-Path $root "benchmarks\results"
New-Item -ItemType Directory -Force -Path $resultsDir | Out-Null
$dashboard = Join-Path $resultsDir "tauri-demo-dashboard.html"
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

function Get-TestCounts {
    param([string]$Path)
    $text = [System.IO.File]::ReadAllText($Path)
    $totalMatch = [regex]::Match($text, '\btests\s+(\d+)')
    $passMatch = [regex]::Match($text, '\bpass\s+(\d+)')
    $failMatch = [regex]::Match($text, '\bfail\s+(\d+)')
    if (-not $totalMatch.Success -or -not $passMatch.Success -or -not $failMatch.Success) {
        throw "could not parse node:test counts from $Path"
    }
    return [ordered]@{
        total = [int]$totalMatch.Groups[1].Value
        pass = [int]$passMatch.Groups[1].Value
        fail = [int]$failMatch.Groups[1].Value
    }
}

function Measure-Fixture {
    param([string]$Path)
    $files = @(Get-ChildItem -Path $Path -Recurse -File)
    $bytes = 0
    foreach ($file in $files) { $bytes += [int64]$file.Length }
    return [ordered]@{
        files = $files.Count
        bytes = $bytes
    }
}

Write-Host "== fixture self-test =="
Invoke-Capture -FilePath "node" -Arguments @("--test", "fixtures/tauri-demo/test-fixture.mjs") -OutFile (Join-Path $rawDir "fixture-test.txt") | Out-Null

Write-Host "== adapter tests =="
Invoke-Capture -FilePath "node" -Arguments @("--test", "integrations/tauri/scan-tauri.test.mjs") -OutFile (Join-Path $rawDir "adapter-test.txt") | Out-Null

Write-Host "== adapter scan: insecure fixture =="
$insecureJsonRel = "benchmarks/raw/tauri-demo/adapter-scan-insecure.json"
$insecureJson = Join-Path $rawDir "adapter-scan-insecure.json"
$insecureExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/tauri/scan-tauri.mjs",
    "fixtures/tauri-demo/insecure",
    "--json", $insecureJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "adapter-scan-insecure-output.txt") -AllowedExitCodes @(1)
if ($insecureExit -ne 1) { throw "expected insecure adapter scan exit code 1, got $insecureExit" }

Write-Host "== adapter scan: hardened fixture =="
$hardenedJsonRel = "benchmarks/raw/tauri-demo/adapter-scan-hardened.json"
$hardenedJson = Join-Path $rawDir "adapter-scan-hardened.json"
$hardenedExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/tauri/scan-tauri.mjs",
    "fixtures/tauri-demo/hardened",
    "--json", $hardenedJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "adapter-scan-hardened-output.txt") -AllowedExitCodes @(0)
if ($hardenedExit -ne 0) { throw "expected hardened adapter scan exit code 0, got $hardenedExit" }

$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("nrea-tauri-e2e-" + [guid]::NewGuid().ToString("N"))
$tempInsecure = Join-Path $tempRoot "tauri-insecure"
$tempHardened = Join-Path $tempRoot "tauri-hardened"
$coreInsecureExit = $null
$coreHardenedExit = $null
try {
    New-Item -ItemType Directory -Force -Path $tempRoot | Out-Null
    Copy-Item -Path (Join-Path $root "fixtures\tauri-demo\insecure") -Destination $tempInsecure -Recurse -Force
    Copy-Item -Path (Join-Path $root "fixtures\tauri-demo\hardened") -Destination $tempHardened -Recurse -Force

    Write-Host "== nrea scan: temp insecure fixture copy =="
    $coreInsecureJsonRel = "benchmarks/raw/tauri-demo/core-adapter-scan-insecure.json"
    $coreInsecureJson = Join-Path $rawDir "core-adapter-scan-insecure.json"
    $coreInsecureExit = Invoke-Capture -FilePath $nrea -Arguments @(
        "scan", $tempInsecure, "--json", $coreInsecureJsonRel
    ) -OutFile (Join-Path $rawDir "core-scan-insecure-output.txt") -AllowedExitCodes @(1)
    if ($coreInsecureExit -ne 1) { throw "expected nrea scan insecure exit code 1, got $coreInsecureExit" }

    Write-Host "== nrea scan: temp hardened fixture copy =="
    $coreHardenedJsonRel = "benchmarks/raw/tauri-demo/core-adapter-scan-hardened.json"
    $coreHardenedJson = Join-Path $rawDir "core-adapter-scan-hardened.json"
    $coreHardenedExit = Invoke-Capture -FilePath $nrea -Arguments @(
        "scan", $tempHardened, "--json", $coreHardenedJsonRel
    ) -OutFile (Join-Path $rawDir "core-scan-hardened-output.txt") -AllowedExitCodes @(0)
    if ($coreHardenedExit -ne 0) { throw "expected nrea scan hardened exit code 0, got $coreHardenedExit" }

    Write-Host "== nrea report: HTML dashboard =="
    & $nrea report --input $coreInsecureJsonRel --format html --output "benchmarks/results/tauri-demo-dashboard.html"
    if ($LASTEXITCODE -ne 0) { throw "nrea report failed with exit code $LASTEXITCODE" }
} finally {
    if (Test-Path $tempRoot) { Remove-Item -Recurse -Force $tempRoot }
}
if (Test-Path $tempRoot) { throw "temp fixture copy directory was not removed" }

Write-Host "== summary evidence =="
$insecureReport = Get-Content $insecureJson -Raw | ConvertFrom-Json
$hardenedReport = Get-Content $hardenedJson -Raw | ConvertFrom-Json
$coreInsecureReport = Get-Content (Join-Path $rawDir "core-adapter-scan-insecure.json") -Raw | ConvertFrom-Json
$coreHardenedReport = Get-Content (Join-Path $rawDir "core-adapter-scan-hardened.json") -Raw | ConvertFrom-Json
$fixtureTestCounts = Get-TestCounts (Join-Path $rawDir "fixture-test.txt")
$adapterTestCounts = Get-TestCounts (Join-Path $rawDir "adapter-test.txt")
if ($fixtureTestCounts.fail -ne 0) { throw "fixture tests reported failures" }
if ($adapterTestCounts.fail -ne 0) { throw "adapter tests reported failures" }

function Get-RuleCounts {
    param($Report)
    $counts = [ordered]@{}
    foreach ($finding in $Report.findings) {
        if (-not $counts.Contains($finding.rule_id)) { $counts[$finding.rule_id] = 0 }
        $counts[$finding.rule_id] = [int]$counts[$finding.rule_id] + 1
    }
    return $counts
}
$insecureRuleCounts = Get-RuleCounts $insecureReport
$hardenedRuleCounts = Get-RuleCounts $hardenedReport
$coreInsecureRuleCounts = Get-RuleCounts $coreInsecureReport
$coreHardenedRuleCounts = Get-RuleCounts $coreHardenedReport

$insecureFixtureStats = Measure-Fixture (Join-Path $root "fixtures\tauri-demo\insecure")
$hardenedFixtureStats = Measure-Fixture (Join-Path $root "fixtures\tauri-demo\hardened")

$summary = [ordered]@{
    schema_version = "1.0"
    label = "MEASURED"
    note = "Synthetic Tauri v2 source/release fixture trees; adapter is experimental; no real Tauri CLI build, binary, updater signature verification, or Tauri runtime was tested."
    generated_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    fixtures = [ordered]@{
        insecure = [ordered]@{
            path = "fixtures/tauri-demo/insecure"
            files = $insecureFixtureStats.files
            bytes = $insecureFixtureStats.bytes
        }
        hardened = [ordered]@{
            path = "fixtures/tauri-demo/hardened"
            files = $hardenedFixtureStats.files
            bytes = $hardenedFixtureStats.bytes
        }
    }
    tests = [ordered]@{
        fixture = $fixtureTestCounts
        adapter = $adapterTestCounts
    }
    adapter = [ordered]@{
        tool = $insecureReport.tool.name
        version = $insecureReport.tool.version
        experimental = $insecureReport.experimental
        insecure = [ordered]@{
            root_label = $insecureReport.root_label
            target_kind = $insecureReport.target_kind
            layout = $insecureReport.layout
            files_found = $insecureReport.files_found
            files_audited = $insecureReport.files_audited
            bytes_audited = $insecureReport.bytes_audited
            configs_found = $insecureReport.configs_found
            configs_parsed = $insecureReport.configs_parsed
            capabilities_found = $insecureReport.capabilities_found
            capabilities_parsed = $insecureReport.capabilities_parsed
            text = $insecureReport.text
            findings_total = $insecureReport.summary.total
            summary = $insecureReport.summary
            findings_by_rule = $insecureRuleCounts
            gate = [ordered]@{ fail_on = "high"; exit_code = $insecureExit }
        }
        hardened = [ordered]@{
            root_label = $hardenedReport.root_label
            target_kind = $hardenedReport.target_kind
            layout = $hardenedReport.layout
            files_found = $hardenedReport.files_found
            files_audited = $hardenedReport.files_audited
            bytes_audited = $hardenedReport.bytes_audited
            configs_found = $hardenedReport.configs_found
            configs_parsed = $hardenedReport.configs_parsed
            capabilities_found = $hardenedReport.capabilities_found
            capabilities_parsed = $hardenedReport.capabilities_parsed
            text = $hardenedReport.text
            findings_total = $hardenedReport.summary.total
            summary = $hardenedReport.summary
            findings_by_rule = $hardenedRuleCounts
            gate = [ordered]@{ fail_on = "high"; exit_code = $hardenedExit }
        }
    }
    core_scan = [ordered]@{
        note = "nrea scan on temporary copies of the synthetic fixture trees; copies removed after the run."
        insecure = [ordered]@{
            tool = $coreInsecureReport.tool.name
            version = $coreInsecureReport.tool.version
            profile = $coreInsecureReport.profile
            root_label = $coreInsecureReport.root_label
            files_scanned = $coreInsecureReport.files_scanned
            total_bytes = $coreInsecureReport.total_bytes
            findings_total = $coreInsecureReport.summary.total
            summary = $coreInsecureReport.summary
            findings_by_rule = $coreInsecureRuleCounts
            exit_code = $coreInsecureExit
        }
        hardened = [ordered]@{
            tool = $coreHardenedReport.tool.name
            version = $coreHardenedReport.tool.version
            profile = $coreHardenedReport.profile
            root_label = $coreHardenedReport.root_label
            files_scanned = $coreHardenedReport.files_scanned
            total_bytes = $coreHardenedReport.total_bytes
            findings_total = $coreHardenedReport.summary.total
            summary = $coreHardenedReport.summary
            findings_by_rule = $coreHardenedRuleCounts
            exit_code = $coreHardenedExit
        }
    }
    hygiene = [ordered]@{
        temp_copy_removed = (-not (Test-Path $tempRoot))
        path_check = "checked after summary write"
    }
}
$summaryPath = Join-Path $rawDir "summary.json"
[System.IO.File]::WriteAllText($summaryPath, (($summary | ConvertTo-Json -Depth 12) + "`n"), (New-Object System.Text.UTF8Encoding($false)))

Write-Host "adapter insecure findings: $($insecureReport.summary.total) (critical $($insecureReport.summary.critical), high $($insecureReport.summary.high), medium $($insecureReport.summary.medium), low $($insecureReport.summary.low), info $($insecureReport.summary.info)); exit $insecureExit"
Write-Host "adapter hardened findings: $($hardenedReport.summary.total); exit $hardenedExit"
Write-Host "core scan insecure findings: $($coreInsecureReport.summary.total) (high $($coreInsecureReport.summary.high), medium $($coreInsecureReport.summary.medium), low $($coreInsecureReport.summary.low)); exit $coreInsecureExit"
Write-Host "core scan hardened findings: $($coreHardenedReport.summary.total) (low $($coreHardenedReport.summary.low)); exit $coreHardenedExit"
Write-Host "tests: fixture $($fixtureTestCounts.pass)/$($fixtureTestCounts.total) pass, adapter $($adapterTestCounts.pass)/$($adapterTestCounts.total) pass"

Write-Host "== dashboard: append Tauri adapter summary =="
$ruleRows = ($insecureRuleCounts.GetEnumerator() | ForEach-Object {
    "<tr><td class=""mono"">$($_.Key)</td><td>$($_.Value)</td></tr>"
}) -join ""
$dashboardSection = @"
<section id="tauri" aria-labelledby="h-tauri"><h2 id="h-tauri">Tauri v2 adapter scan (experimental, synthetic fixture)</h2><div class="note"><b>MEASURED</b> on synthetic fixture trees only. No real Tauri CLI build, Rust toolchain, binary, updater signature verification, or Tauri runtime was tested. Static configuration/exposure checks only.</div><div class="grid"><div class="card"><div class="k">Insecure fixture files / bytes</div><div class="v">$($insecureFixtureStats.files) / $($insecureFixtureStats.bytes)</div></div><div class="card"><div class="k">Adapter insecure findings</div><div class="v">$($insecureReport.summary.total)</div></div><div class="card"><div class="k">Adapter hardened findings</div><div class="v">$($hardenedReport.summary.total)</div></div><div class="card"><div class="k">Adapter gate exit (--fail-on high)</div><div class="v">$insecureExit / $hardenedExit</div></div><div class="card"><div class="k">Core nrea scan insecure findings</div><div class="v">$($coreInsecureReport.summary.total)</div></div><div class="card"><div class="k">Core nrea scan hardened findings</div><div class="v">$($coreHardenedReport.summary.total)</div></div><div class="card"><div class="k">Tests (fixture / adapter)</div><div class="v">$($fixtureTestCounts.pass)/$($fixtureTestCounts.total) · $($adapterTestCounts.pass)/$($adapterTestCounts.total)</div></div></div><div class="table-wrap"><table><thead><tr><th scope="col">Fixture</th><th scope="col">Files</th><th scope="col">Bytes</th><th scope="col">Adapter findings</th><th scope="col">Gate exit</th></tr></thead><tbody><tr><td class="mono">fixtures/tauri-demo/insecure</td><td>$($insecureFixtureStats.files)</td><td>$($insecureFixtureStats.bytes)</td><td>$($insecureReport.summary.total): critical $($insecureReport.summary.critical), high $($insecureReport.summary.high), medium $($insecureReport.summary.medium), low $($insecureReport.summary.low), info $($insecureReport.summary.info)</td><td>$insecureExit</td></tr><tr><td class="mono">fixtures/tauri-demo/hardened</td><td>$($hardenedFixtureStats.files)</td><td>$($hardenedFixtureStats.bytes)</td><td>$($hardenedReport.summary.total)</td><td>$hardenedExit</td></tr></tbody></table></div><div class="table-wrap"><table><thead><tr><th scope="col">Adapter rule (insecure fixture)</th><th scope="col">Findings</th></tr></thead><tbody>$ruleRows</tbody></table></div><div class="note">Evidence: <code>benchmarks/raw/tauri-demo/adapter-scan-insecure.json</code>, <code>adapter-scan-hardened.json</code>, <code>core-adapter-scan-insecure.json</code>, <code>core-adapter-scan-hardened.json</code>, <code>summary.json</code>. Rules: NREA-TAURI-001..060. Core <code>nrea scan</code> ran on temporary fixture copies that were removed after the run.</div></section>
"@
$dashboardHtml = [System.IO.File]::ReadAllText($dashboard)
if (-not $dashboardHtml.Contains("</main>")) { throw "dashboard is missing </main>" }
$dashboardHtml = $dashboardHtml.Replace("</main>", ($dashboardSection + "</main>"))
[System.IO.File]::WriteAllText($dashboard, $dashboardHtml, (New-Object System.Text.UTF8Encoding($false)))

Write-Host "== raw evidence path hygiene =="
$userPathPattern = '(?i)C:[\\/]+Users[\\/]+(?!Public\b)[A-Za-z0-9._-]+[\\/]'
$anyDrivePath = '(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/]'
$secretMarkers = @(
    "DEMO_ONLY_NOT_A_REAL_SECRET_0001",
    "DEMO_ONLY_NOT_A_REAL_KEY_0001",
    "demo-only-placeholder-private-key",
    "DEMO_ONLY_PUBLIC_KEY_PLACEHOLDER_NOT_SECRET_0001"
)
$evidenceFiles = @(Get-ChildItem -Path $rawDir -File) + @(Get-Item -Path $dashboard)
$badFiles = @()
foreach ($file in $evidenceFiles) {
    $content = Get-Content -Path $file.FullName -Raw
    if ($content -match $userPathPattern) { $badFiles += $file.Name }
    if ($content -match $anyDrivePath) { $badFiles += "$($file.Name) (drive path)" }
    if ($content.Contains($tempRoot)) { $badFiles += "$($file.Name) (temp path)" }
    if ($content.Contains($root)) { $badFiles += "$($file.Name) (repo path)" }
    if ([regex]::Matches($content, [regex]::Escape("<TEMP>")).Count -gt 20) { $badFiles += "$($file.Name) (garbled temp scrub)" }
    foreach ($marker in $secretMarkers) {
        if ($content.Contains($marker)) { $badFiles += "$($file.Name) (secret placeholder value)" }
    }
}
if ($badFiles.Count -gt 0) {
    throw "evidence contains local absolute/temp/repo paths or secret placeholder values: $($badFiles -join ', ')"
}
Write-Host "no absolute/temp/repo paths or secret placeholder values in evidence ($($evidenceFiles.Count) files)"
Write-Host "== tauri e2e done =="
