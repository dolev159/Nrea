# Electron/ASAR/fuse release-auditing e2e on the synthetic first-party fixture.
# Experimental adapters: builds resources/app.asar and the synthetic fuse
# binaries, runs fixture + adapter + fuse-adapter tests, runs the optional ASAR
# adapter and fuse adapter on the fixture, extracts the archive to a temp tree,
# runs the real `nrea scan` + `nrea report` on that extracted tree, and writes
# raw evidence under benchmarks/raw/electron-demo/ plus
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

Write-Host "== build fixture fuse binaries (idempotence check) =="
$fuseBuildScript = Join-Path $root "fixtures\electron-demo\build-fuses.mjs"
$insecureFusePath = Join-Path $root "fixtures\electron-demo\resources\electron.exe"
$hardenedFusePath = Join-Path $root "fixtures\electron-demo\resources\electron-hardened.exe"
& node $fuseBuildScript
if ($LASTEXITCODE -ne 0) { throw "build-fuses.mjs failed with exit code $LASTEXITCODE" }
$insecureFuseHash1 = (Get-FileHash -Algorithm SHA256 -Path $insecureFusePath).Hash.ToLowerInvariant()
$hardenedFuseHash1 = (Get-FileHash -Algorithm SHA256 -Path $hardenedFusePath).Hash.ToLowerInvariant()
& node $fuseBuildScript | Out-Null
if ($LASTEXITCODE -ne 0) { throw "second build-fuses.mjs failed with exit code $LASTEXITCODE" }
$insecureFuseHash2 = (Get-FileHash -Algorithm SHA256 -Path $insecureFusePath).Hash.ToLowerInvariant()
$hardenedFuseHash2 = (Get-FileHash -Algorithm SHA256 -Path $hardenedFusePath).Hash.ToLowerInvariant()
if ($insecureFuseHash1 -ne $insecureFuseHash2) { throw "build-fuses.mjs is not idempotent for electron.exe: $insecureFuseHash1 != $insecureFuseHash2" }
if ($hardenedFuseHash1 -ne $hardenedFuseHash2) { throw "build-fuses.mjs is not idempotent for electron-hardened.exe: $hardenedFuseHash1 != $hardenedFuseHash2" }
& node $fuseBuildScript --check
if ($LASTEXITCODE -ne 0) { throw "build-fuses.mjs --check failed with exit code $LASTEXITCODE" }
Write-Host "electron.exe sha256 $insecureFuseHash1 (rebuild idempotent)"
Write-Host "electron-hardened.exe sha256 $hardenedFuseHash1 (rebuild idempotent)"

Write-Host "== fixture tests =="
Invoke-Capture -FilePath "node" -Arguments @("--test", "fixtures/electron-demo/test-fixture.mjs") -OutFile (Join-Path $rawDir "fixture-test.txt") | Out-Null

Write-Host "== adapter tests =="
Invoke-Capture -FilePath "node" -Arguments @("--test", "integrations/electron/scan-asar.test.mjs") -OutFile (Join-Path $rawDir "adapter-test.txt") | Out-Null

Write-Host "== fuse adapter tests =="
Invoke-Capture -FilePath "node" -Arguments @("--test", "integrations/electron/scan-fuses.test.mjs") -OutFile (Join-Path $rawDir "fuse-adapter-test.txt") | Out-Null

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

Write-Host "== fuse adapter scan: fixture release =="
$fuseJsonRel = "benchmarks/raw/electron-demo/fuse-scan.json"
$fuseJson = Join-Path $rawDir "fuse-scan.json"
$fuseExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/electron/scan-fuses.mjs",
    "fixtures/electron-demo",
    "--json", $fuseJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "fuse-scan-output.txt") -AllowedExitCodes @(1)
if ($fuseExit -ne 1) { throw "expected fuse adapter policy gate exit code 1, got $fuseExit" }

Write-Host "== fuse adapter scan: hardened binary =="
$fuseHardenedJsonRel = "benchmarks/raw/electron-demo/fuse-scan-hardened.json"
$fuseHardenedJson = Join-Path $rawDir "fuse-scan-hardened.json"
$fuseHardenedExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/electron/scan-fuses.mjs",
    "fixtures/electron-demo/resources/electron-hardened.exe",
    "--json", $fuseHardenedJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "fuse-scan-hardened-output.txt") -AllowedExitCodes @(0)
if ($fuseHardenedExit -ne 0) { throw "expected hardened fuse scan exit code 0, got $fuseHardenedExit" }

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
$fuseReport = Get-Content $fuseJson -Raw | ConvertFrom-Json
$fuseHardenedReport = Get-Content $fuseHardenedJson -Raw | ConvertFrom-Json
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
$fuseRuleCounts = [ordered]@{}
foreach ($finding in $fuseReport.findings) {
    if (-not $fuseRuleCounts.Contains($finding.rule_id)) { $fuseRuleCounts[$finding.rule_id] = 0 }
    $fuseRuleCounts[$finding.rule_id] = [int]$fuseRuleCounts[$finding.rule_id] + 1
}

$summary = [ordered]@{
    schema_version = "1.0"
    label = "MEASURED"
    note = "Synthetic Electron-style ASAR archive and synthetic ASCII fuse binaries; adapters are experimental; no real Electron app, binary, or runtime was tested."
    generated_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    fixture_archive = [ordered]@{
        path = "fixtures/electron-demo/resources/app.asar"
        bytes = (Get-Item $asarPath).Length
        sha256 = $asarHash1
        rebuild_idempotent = ($asarHash1 -eq $asarHash2)
    }
    fixture_fuses = [ordered]@{
        note = "Synthetic plain-ASCII test files with valid Electron fuse sentinel/wire bytes; not real executables and no real Electron binary is included."
        insecure = [ordered]@{
            path = "fixtures/electron-demo/resources/electron.exe"
            mode = "default-insecure"
            bytes = (Get-Item $insecureFusePath).Length
            sha256 = $insecureFuseHash1
            rebuild_idempotent = ($insecureFuseHash1 -eq $insecureFuseHash2)
        }
        hardened = [ordered]@{
            path = "fixtures/electron-demo/resources/electron-hardened.exe"
            mode = "hardened"
            bytes = (Get-Item $hardenedFusePath).Length
            sha256 = $hardenedFuseHash1
            rebuild_idempotent = ($hardenedFuseHash1 -eq $hardenedFuseHash2)
        }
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
    fuse_adapter = [ordered]@{
        tool = $fuseReport.tool.name
        version = $fuseReport.tool.version
        experimental = $fuseReport.experimental
        binaries_found = $fuseReport.binaries_found
        binaries_scanned = $fuseReport.binaries_scanned
        binaries_inspected = $fuseReport.binaries_inspected
        findings_total = $fuseReport.summary.total
        summary = $fuseReport.summary
        findings_by_rule = $fuseRuleCounts
        gate = [ordered]@{ fail_on = "high"; exit_code = $fuseExit }
        hardened_single_binary = [ordered]@{
            root_label = $fuseHardenedReport.root_label
            binaries_inspected = $fuseHardenedReport.binaries_inspected
            findings_total = $fuseHardenedReport.summary.total
            summary = $fuseHardenedReport.summary
            gate = [ordered]@{ fail_on = "high"; exit_code = $fuseHardenedExit }
        }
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
Write-Host "fuse adapter findings: $($fuseReport.summary.total) (high $($fuseReport.summary.high), medium $($fuseReport.summary.medium), low $($fuseReport.summary.low)); hardened binary findings: $($fuseHardenedReport.summary.total)"

Write-Host "== dashboard: append synthetic fuse-scan summary =="
$dashboardSection = @"
<section id="electron-fuse" aria-labelledby="h-electron-fuse"><h2 id="h-electron-fuse">Electron fuse scan (experimental, synthetic fixture)</h2><div class="note"><b>MEASURED</b> on synthetic fixture binaries only. No real Electron binary or runtime was tested. Fuses are package-time flags, not encryption or signing; OS code signing protects the bits from being flipped back.</div><div class="grid"><div class="card"><div class="k">Binaries inspected</div><div class="v">$($fuseReport.binaries_inspected)/$($fuseReport.binaries_found)</div></div><div class="card"><div class="k">Default-insecure findings</div><div class="v">$($fuseReport.summary.total)</div></div><div class="card"><div class="k">Hardened binary findings</div><div class="v">$($fuseHardenedReport.summary.total)</div></div><div class="card"><div class="k">Gate exit (--fail-on high)</div><div class="v">$fuseExit / $fuseHardenedExit</div></div></div><div class="table-wrap"><table><thead><tr><th scope="col">Fixture binary</th><th scope="col">Findings</th></tr></thead><tbody><tr><td class="mono">resources/electron.exe (default-insecure)</td><td>$($fuseReport.summary.total): high $($fuseReport.summary.high), medium $($fuseReport.summary.medium), low $($fuseReport.summary.low); exit $fuseExit</td></tr><tr><td class="mono">resources/electron-hardened.exe (hardened)</td><td>$($fuseHardenedReport.summary.total); exit $fuseHardenedExit</td></tr></tbody></table></div><div class="note">Evidence: <code>benchmarks/raw/electron-demo/fuse-scan.json</code>, <code>fuse-scan-hardened.json</code>, <code>summary.json</code>. Rules: NREA-EFUSE-001..014.</div></section>
"@
$dashboardPath = Join-Path $root "benchmarks\results\electron-demo-dashboard.html"
$dashboardHtml = [System.IO.File]::ReadAllText($dashboardPath)
if (-not $dashboardHtml.Contains("</main>")) { throw "dashboard is missing </main>" }
$dashboardHtml = $dashboardHtml.Replace("</main>", ($dashboardSection + "</main>"))
[System.IO.File]::WriteAllText($dashboardPath, $dashboardHtml, (New-Object System.Text.UTF8Encoding($false)))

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
