# Unreal Engine release-auditing e2e on the synthetic first-party fixture.
# Experimental adapter: builds the synthetic Game-Windows.pak and IoStore
# Game-Windows.utoc/.ucas (idempotence check), runs fixture + adapter tests,
# runs the optional Unreal adapter on the fixture release tree, on the single
# .pak and on the single .utoc, runs the real `nrea scan` + `nrea report` on the
# fixture tree, and writes raw evidence under benchmarks/raw/unreal-demo/ plus
# benchmarks/results/unreal-demo-dashboard.html.
# No Unreal Engine editor/runtime is used. The adapter parses pak footers and
# bounded IoStore .utoc metadata in memory (no extraction/decryption), so no
# temp extraction tree is needed.
# Usage (from repo root): powershell -ExecutionPolicy Bypass -File scripts/unreal-e2e.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$rawDir = Join-Path $root "benchmarks\raw\unreal-demo"
New-Item -ItemType Directory -Force -Path $rawDir | Out-Null
$resultsDir = Join-Path $root "benchmarks\results"
New-Item -ItemType Directory -Force -Path $resultsDir | Out-Null
$dashboard = Join-Path $resultsDir "unreal-demo-dashboard.html"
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

Write-Host "== build fixture pak + iostore (idempotence check) =="
$buildScript = "fixtures/unreal-demo/build-pak.mjs"
& node $buildScript
if ($LASTEXITCODE -ne 0) { throw "build-pak.mjs failed with exit code $LASTEXITCODE" }
$paksDir = Join-Path $root "fixtures\unreal-demo\release\Game\Content\Paks"
$pakPath = Join-Path $paksDir "Game-Windows.pak"
$utocPath = Join-Path $paksDir "Game-Windows.utoc"
$ucasPath = Join-Path $paksDir "Game-Windows.ucas"
$pakHash1 = (Get-FileHash -Algorithm SHA256 -Path $pakPath).Hash.ToLowerInvariant()
$utocHash1 = (Get-FileHash -Algorithm SHA256 -Path $utocPath).Hash.ToLowerInvariant()
$ucasHash1 = (Get-FileHash -Algorithm SHA256 -Path $ucasPath).Hash.ToLowerInvariant()
& node $buildScript | Out-Null
if ($LASTEXITCODE -ne 0) { throw "second build-pak.mjs failed with exit code $LASTEXITCODE" }
$pakHash2 = (Get-FileHash -Algorithm SHA256 -Path $pakPath).Hash.ToLowerInvariant()
$utocHash2 = (Get-FileHash -Algorithm SHA256 -Path $utocPath).Hash.ToLowerInvariant()
$ucasHash2 = (Get-FileHash -Algorithm SHA256 -Path $ucasPath).Hash.ToLowerInvariant()
if ($pakHash1 -ne $pakHash2) { throw "build-pak.mjs is not idempotent (pak): $pakHash1 != $pakHash2" }
if ($utocHash1 -ne $utocHash2) { throw "build-pak.mjs is not idempotent (utoc): $utocHash1 != $utocHash2" }
if ($ucasHash1 -ne $ucasHash2) { throw "build-pak.mjs is not idempotent (ucas): $ucasHash1 != $ucasHash2" }
Write-Host "Game-Windows.pak sha256 $pakHash1 (rebuild idempotent)"
Write-Host "Game-Windows.utoc sha256 $utocHash1 (rebuild idempotent)"
Write-Host "Game-Windows.ucas sha256 $ucasHash1 (rebuild idempotent)"

Write-Host "== fixture tests =="
Invoke-Capture -FilePath "node" -Arguments @("--test", "fixtures/unreal-demo/test-fixture.mjs") -OutFile (Join-Path $rawDir "fixture-test.txt") | Out-Null

Write-Host "== adapter tests =="
Invoke-Capture -FilePath "node" -Arguments @("--test", "integrations/unreal/scan-unreal.test.mjs") -OutFile (Join-Path $rawDir "adapter-test.txt") | Out-Null

Write-Host "== adapter scan: fixture release tree =="
$pakJsonRel = "benchmarks/raw/unreal-demo/pak-scan.json"
$pakJson = Join-Path $rawDir "pak-scan.json"
$adapterExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/unreal/scan-unreal.mjs",
    "fixtures/unreal-demo/release/Game",
    "--json", $pakJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "adapter-scan-output.txt") -AllowedExitCodes @(1)
if ($adapterExit -ne 1) { throw "expected adapter policy gate exit code 1, got $adapterExit" }

Write-Host "== adapter scan: single fixture .pak =="
$singleJsonRel = "benchmarks/raw/unreal-demo/pak-single-scan.json"
$singleJson = Join-Path $rawDir "pak-single-scan.json"
$singleExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/unreal/scan-unreal.mjs",
    "fixtures/unreal-demo/release/Game/Content/Paks/Game-Windows.pak",
    "--json", $singleJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "adapter-single-scan-output.txt") -AllowedExitCodes @(1)
if ($singleExit -ne 1) { throw "expected single-pak adapter policy gate exit code 1, got $singleExit" }

Write-Host "== adapter scan: single fixture .utoc =="
$utocJsonRel = "benchmarks/raw/unreal-demo/utoc-scan.json"
$utocJson = Join-Path $rawDir "utoc-scan.json"
$utocExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/unreal/scan-unreal.mjs",
    "fixtures/unreal-demo/release/Game/Content/Paks/Game-Windows.utoc",
    "--json", $utocJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "adapter-utoc-scan-output.txt") -AllowedExitCodes @(0)
if ($utocExit -ne 0) { throw "expected single-utoc adapter gate exit code 0, got $utocExit" }

Write-Host "== nrea scan: fixture release tree =="
$coreJsonRel = "benchmarks/raw/unreal-demo/scan-fixture.json"
$coreJson = Join-Path $rawDir "scan-fixture.json"
$coreExit = Invoke-Capture -FilePath $nrea -Arguments @(
    "scan", "fixtures/unreal-demo/release/Game", "--json", $coreJsonRel
) -OutFile (Join-Path $rawDir "core-scan-output.txt") -AllowedExitCodes @(0, 1)

Write-Host "== nrea report: HTML dashboard =="
& $nrea report --input $coreJsonRel --format html --output "benchmarks/results/unreal-demo-dashboard.html"
if ($LASTEXITCODE -ne 0) { throw "nrea report failed with exit code $LASTEXITCODE" }

Write-Host "== summary evidence =="
$pakReport = Get-Content $pakJson -Raw | ConvertFrom-Json
$singleReport = Get-Content $singleJson -Raw | ConvertFrom-Json
$utocReport = Get-Content $utocJson -Raw | ConvertFrom-Json
$coreReport = Get-Content $coreJson -Raw | ConvertFrom-Json
$adapterRuleCounts = [ordered]@{}
foreach ($finding in $pakReport.findings) {
    if (-not $adapterRuleCounts.Contains($finding.rule_id)) { $adapterRuleCounts[$finding.rule_id] = 0 }
    $adapterRuleCounts[$finding.rule_id] = [int]$adapterRuleCounts[$finding.rule_id] + 1
}
$utocRuleCounts = [ordered]@{}
foreach ($finding in $utocReport.findings) {
    if (-not $utocRuleCounts.Contains($finding.rule_id)) { $utocRuleCounts[$finding.rule_id] = 0 }
    $utocRuleCounts[$finding.rule_id] = [int]$utocRuleCounts[$finding.rule_id] + 1
}
$coreRuleCounts = [ordered]@{}
foreach ($finding in $coreReport.findings) {
    if (-not $coreRuleCounts.Contains($finding.rule_id)) { $coreRuleCounts[$finding.rule_id] = 0 }
    $coreRuleCounts[$finding.rule_id] = [int]$coreRuleCounts[$finding.rule_id] + 1
}

$summary = [ordered]@{
    schema_version = "1.0"
    label = "MEASURED"
    note = "Synthetic Unreal Engine style fixture; adapter is experimental; no real Unreal project, editor or runtime was tested."
    generated_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    fixture_archive = [ordered]@{
        path = "fixtures/unreal-demo/release/Game/Content/Paks/Game-Windows.pak"
        bytes = (Get-Item $pakPath).Length
        sha256 = $pakHash1
        rebuild_idempotent = ($pakHash1 -eq $pakHash2)
        pak_version = $pakReport.archives[0].pak_version
        pak_layout = $pakReport.archives[0].pak_layout
        entries_scanned = $pakReport.archives[0].entries_scanned
    }
    fixture_iostore = [ordered]@{
        utoc_path = "fixtures/unreal-demo/release/Game/Content/Paks/Game-Windows.utoc"
        utoc_bytes = (Get-Item $utocPath).Length
        utoc_sha256 = $utocHash1
        ucas_path = "fixtures/unreal-demo/release/Game/Content/Paks/Game-Windows.ucas"
        ucas_bytes = (Get-Item $ucasPath).Length
        ucas_sha256 = $ucasHash1
        rebuild_idempotent = (($utocHash1 -eq $utocHash2) -and ($ucasHash1 -eq $ucasHash2))
        utoc_version = $utocReport.containers[0].utoc_version
        header_size = $utocReport.containers[0].header_size
        chunk_count = $utocReport.containers[0].chunk_count
        compression_block_count = $utocReport.containers[0].compression_block_count
        compression_methods = $utocReport.containers[0].compression_methods
        encryption_status = $utocReport.containers[0].encryption_status
        encryption_method = $utocReport.containers[0].encryption_method
    }
    adapter_release_tree = [ordered]@{
        tool = $pakReport.tool.name
        version = $pakReport.tool.version
        experimental = $pakReport.experimental
        root_label = $pakReport.root_label
        archives_found = $pakReport.archives_found
        archives_scanned = $pakReport.archives_scanned
        containers_found = $pakReport.containers_found
        containers_scanned = $pakReport.containers_scanned
        loose_files_scanned = $pakReport.files.files_scanned
        entries_scanned = $pakReport.archives[0].entries_scanned
        text_files_scanned = $pakReport.archives[0].text.files_scanned
        text_bytes_scanned = $pakReport.archives[0].text.bytes_scanned
        findings_total = $pakReport.summary.total
        summary = $pakReport.summary
        findings_by_rule = $adapterRuleCounts
        gate = [ordered]@{ fail_on = "high"; exit_code = $adapterExit }
    }
    adapter_single_pak = [ordered]@{
        target_kind = $singleReport.target_kind
        root_label = $singleReport.root_label
        entries_scanned = $singleReport.archives[0].entries_scanned
        findings_total = $singleReport.summary.total
        summary = $singleReport.summary
        gate = [ordered]@{ fail_on = "high"; exit_code = $singleExit }
    }
    adapter_single_utoc = [ordered]@{
        target_kind = $utocReport.target_kind
        root_label = $utocReport.root_label
        utoc_version = $utocReport.containers[0].utoc_version
        chunk_count = $utocReport.containers[0].chunk_count
        compression_methods = $utocReport.containers[0].compression_methods
        encryption_status = $utocReport.containers[0].encryption_status
        ucas_present = $utocReport.containers[0].ucas_present
        findings_total = $utocReport.summary.total
        summary = $utocReport.summary
        findings_by_rule = $utocRuleCounts
        gate = [ordered]@{ fail_on = "high"; exit_code = $utocExit }
    }
    core_scan_fixture_tree = [ordered]@{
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
    temp_dirs = "none created by e2e; adapter parses pak and bounded iostore metadata in memory; tests remove their temp dirs"
}
$summaryPath = Join-Path $rawDir "summary.json"
[System.IO.File]::WriteAllText($summaryPath, (($summary | ConvertTo-Json -Depth 8) + "`n"), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "adapter release-tree findings: $($pakReport.summary.total) (high $($pakReport.summary.high), medium $($pakReport.summary.medium), info $($pakReport.summary.info))"
Write-Host "adapter single-pak findings: $($singleReport.summary.total) (high $($singleReport.summary.high), medium $($singleReport.summary.medium), info $($singleReport.summary.info))"
Write-Host "adapter single-utoc findings: $($utocReport.summary.total) (high $($utocReport.summary.high), medium $($utocReport.summary.medium), info $($utocReport.summary.info))"
Write-Host "core findings on fixture tree: $($coreReport.summary.total) (high $($coreReport.summary.high), medium $($coreReport.summary.medium), low $($coreReport.summary.low))"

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
Write-Host "== unreal e2e done =="
