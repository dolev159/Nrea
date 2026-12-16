# Web release-bundle auditing end-to-end on the first-party synthetic fixture.
# Experimental adapter: builds the ignored synthetic fixtures/web-demo/release/.env
# deterministically (idempotence check), runs the fixture self-test, adapter tests,
# adapter scans (fixture release, single minified bundle, clean temp control), core
# `nrea scan` + `nrea report`, and writes raw evidence under
# benchmarks/raw/web-demo/ plus benchmarks/results/web-demo-dashboard.html.
# No real web application, network calls, paid services, or execution of scanned
# files is involved. Temporary directories are removed and asserted gone.
#
# Usage (from repo root): powershell -ExecutionPolicy Bypass -File scripts/web-e2e.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$rawDir = Join-Path $root "benchmarks\raw\web-demo"
$resultsDir = Join-Path $root "benchmarks\results"
$dashboard = Join-Path $resultsDir "web-demo-dashboard.html"
$fixtureDir = Join-Path $root "fixtures\web-demo"
$fixtureRelease = Join-Path $fixtureDir "release"
$fixtureBuild = Join-Path $fixtureDir "build-fixture.mjs"
$fixtureSelfTest = Join-Path $fixtureDir "fixture-self-test.mjs"
$nrea = Join-Path $root "target\release\nrea.exe"

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Scrub-Text {
    param([string]$Text, [string]$TempRoot)
    $variants = @($root, $TempRoot, $env:USERPROFILE, $env:TEMP)
    $variants = @($variants | Where-Object { $_ } | Sort-Object -Property Length -Descending -Unique)
    foreach ($v in $variants) {
        foreach ($candidate in @($v, $v.TrimEnd('\', '/'))) {
            if (-not $candidate) { continue }
            $escaped = $candidate -replace '\\', '\\'
            $fwd = $candidate -replace '\\', '/'
            $Text = $Text.Replace($escaped, '<path>')
            $Text = $Text.Replace($candidate, '<path>')
            $Text = $Text.Replace($fwd, '<path>')
        }
    }
    return $Text
}

function Invoke-Capture {
    param(
        [string]$FilePath,
        [string[]]$Arguments,
        [string]$WorkingDirectory = $root
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = (($Arguments | ForEach-Object {
        if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
    }) -join ' ')
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $psi.CreateNoWindow = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    $combined = (($stdout + $stderr) -split "`r?`n") | Where-Object { $_ -ne '' }
    return @{ ExitCode = $proc.ExitCode; Output = (($combined | Out-String).TrimEnd()) }
}

function Get-RuleCounts {
    param($Findings)
    $counts = [ordered]@{}
    foreach ($f in @($Findings)) {
        if ($null -eq $f) { continue }
        $rid = [string]$f.rule_id
        if ($counts.Contains($rid)) { $counts[$rid] = [int]$counts[$rid] + 1 }
        else { $counts[$rid] = 1 }
    }
    return $counts
}

function Get-TreeDigest {
    param([string]$Dir)
    $resolved = (Resolve-Path $Dir).Path
    $files = @(Get-ChildItem -Path $resolved -Recurse -File | Sort-Object FullName)
    $sb = New-Object System.Text.StringBuilder
    foreach ($f in $files) {
        $rel = $f.FullName.Substring($resolved.Length).TrimStart('\', '/') -replace '\\', '/'
        $h = (Get-FileHash -Algorithm SHA256 -Path $f.FullName).Hash.ToLowerInvariant()
        [void]$sb.AppendLine("$rel $($f.Length) $h")
    }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($sb.ToString())
    $sha = [System.Security.Cryptography.SHA256]::Create().ComputeHash($bytes)
    return (($sha | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Get-FixtureFile {
    param([string]$Rel)
    return Get-Item -Path (Join-Path $fixtureRelease ($Rel -replace '/', '\'))
}

function Get-FileSha256 {
    param([string]$Path)
    return (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant()
}

if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw 'node was not found on PATH' }
if (-not (Test-Path $fixtureBuild)) { throw "missing fixture build script: $fixtureBuild" }
if (-not (Test-Path $fixtureSelfTest)) { throw "missing fixture self-test: $fixtureSelfTest" }
if (-not (Test-Path $nrea)) {
    Write-Host "== build nrea (release) =="
    & cargo build --release -p nrea-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
}

if (Test-Path $rawDir) { Remove-Item -Recurse -Force $rawDir }
New-Item -ItemType Directory -Force -Path $rawDir, $resultsDir | Out-Null

$nodeVersion = (Invoke-Capture -FilePath 'node' -Arguments @('--version')).Output
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("nrea-web-e2e-" + [guid]::NewGuid().ToString("N"))

try {
    Write-Host "== fixture build idempotence =="
    $build1 = Invoke-Capture -FilePath 'node' -Arguments @('fixtures/web-demo/build-fixture.mjs')
    if ($build1.ExitCode -ne 0) { throw "build-fixture.mjs failed: $($build1.Output)" }
    $treeHash1 = Get-TreeDigest $fixtureRelease
    $build2 = Invoke-Capture -FilePath 'node' -Arguments @('fixtures/web-demo/build-fixture.mjs')
    if ($build2.ExitCode -ne 0) { throw "second build-fixture.mjs failed: $($build2.Output)" }
    $treeHash2 = Get-TreeDigest $fixtureRelease
    if ($treeHash1 -ne $treeHash2) { throw "build-fixture.mjs is not idempotent: $treeHash1 != $treeHash2" }
    $buildText = "tree sha256: $treeHash1 (rebuild idempotent)`n$($build1.Output)`n"
    Write-Utf8NoBom -Path (Join-Path $rawDir 'build-idempotence.txt') -Text (Scrub-Text $buildText $work)
    Write-Host "release tree sha256 $treeHash1 (rebuild idempotent)"

    Write-Host "== fixture self-test =="
    $selfTest = Invoke-Capture -FilePath 'node' -Arguments @('fixtures/web-demo/fixture-self-test.mjs')
    $selfTestText = Scrub-Text $selfTest.Output $work
    Write-Utf8NoBom -Path (Join-Path $rawDir 'fixture-self-test.txt') -Text ($selfTestText + "`n")
    $selfMatch = [regex]::Match($selfTestText, 'fixture web-demo self-test:\s+(\d+)/(\d+) checks passed')
    if ($selfTest.ExitCode -ne 0 -or -not $selfMatch.Success) {
        throw "fixture self-test failed (exit $($selfTest.ExitCode)): $selfTestText"
    }
    $selfPassed = [int]$selfMatch.Groups[1].Value
    $selfTotal = [int]$selfMatch.Groups[2].Value
    if ($selfPassed -ne $selfTotal -or $selfTotal -lt 10) {
        throw "unexpected fixture self-test result: $selfPassed/$selfTotal"
    }
    Write-Host "fixture self-test: $selfPassed/$selfTotal passed"

    Write-Host "== adapter tests =="
    $adapterTests = Invoke-Capture -FilePath 'node' -Arguments @('--test', 'integrations/web/scan-web.test.mjs')
    $adapterTestText = Scrub-Text $adapterTests.Output $work
    Write-Utf8NoBom -Path (Join-Path $rawDir 'adapter-test.txt') -Text ($adapterTestText + "`n")
    if ($adapterTests.ExitCode -ne 0) { throw "adapter tests failed (exit $($adapterTests.ExitCode)): $adapterTestText" }
    $testTotalMatch = [regex]::Match($adapterTestText, 'tests\s+(\d+)')
    $testPassMatch = [regex]::Match($adapterTestText, 'pass\s+(\d+)')
    $testFailMatch = [regex]::Match($adapterTestText, 'fail\s+(\d+)')
    if (-not $testTotalMatch.Success -or -not $testPassMatch.Success -or -not $testFailMatch.Success) {
        throw "could not parse adapter test summary: $adapterTestText"
    }
    $testTotal = [int]$testTotalMatch.Groups[1].Value
    $testPassed = [int]$testPassMatch.Groups[1].Value
    $testFailed = [int]$testFailMatch.Groups[1].Value
    if ($testFailed -ne 0 -or $testPassed -ne $testTotal -or $testTotal -lt 12) {
        throw "unexpected adapter test summary: total=$testTotal pass=$testPassed fail=$testFailed"
    }
    Write-Host "adapter tests: $testPassed/$testTotal passed"

    Write-Host "== adapter scan: fixture release =="
    $adapterJsonRel = 'benchmarks/raw/web-demo/adapter-scan.json'
    $adapterJson = Join-Path $rawDir 'adapter-scan.json'
    $adapterScan = Invoke-Capture -FilePath 'node' -Arguments @(
        'integrations/web/scan-web.mjs',
        'fixtures/web-demo/release',
        '--json', $adapterJsonRel,
        '--fail-on', 'high'
    )
    Write-Utf8NoBom -Path (Join-Path $rawDir 'adapter-scan-output.txt') -Text ((Scrub-Text $adapterScan.Output $work) + "`n")
    if ($adapterScan.ExitCode -ne 1) { throw "expected adapter gate exit code 1, got $($adapterScan.ExitCode): $($adapterScan.Output)" }
    $adapterReport = Get-Content $adapterJson -Raw | ConvertFrom-Json
    if ($adapterReport.summary.total -ne 21 -or $adapterReport.summary.critical -ne 0 -or $adapterReport.summary.high -ne 5 -or $adapterReport.summary.medium -ne 7 -or $adapterReport.summary.low -ne 6 -or $adapterReport.summary.info -ne 3) {
        throw "unexpected adapter summary: $($adapterReport.summary | ConvertTo-Json -Compress)"
    }
    if ($adapterReport.files.files_found -ne 13 -or $adapterReport.files.files_scanned -ne 13 -or $adapterReport.files.js_files_scanned -ne 4 -or $adapterReport.files.bundles_minified -ne 1 -or $adapterReport.files.bundles_readable -ne 3 -or $adapterReport.files.source_maps_found -ne 1 -or $adapterReport.files.source_maps_inspected -ne 1) {
        throw "unexpected adapter file/bundle counts"
    }
    $adapterRules = Get-RuleCounts $adapterReport.findings
    $expectedAdapterRules = [ordered]@{
        'NREA-WEB-001' = 1; 'NREA-WEB-002' = 2; 'NREA-WEB-003' = 2; 'NREA-WEB-004' = 3; 'NREA-WEB-005' = 1;
        'NREA-WEB-006' = 1; 'NREA-WEB-007' = 1; 'NREA-WEB-008' = 1; 'NREA-WEB-009' = 1; 'NREA-WEB-010' = 1;
        'NREA-WEB-011' = 1; 'NREA-WEB-012' = 1; 'NREA-WEB-013' = 1; 'NREA-WEB-014' = 1; 'NREA-WEB-015' = 1;
        'NREA-WEB-ARCH-001' = 2
    }
    foreach ($rule in $expectedAdapterRules.Keys) {
        if (-not $adapterRules.Contains($rule) -or [int]$adapterRules[$rule] -ne [int]$expectedAdapterRules[$rule]) {
            throw "unexpected adapter rule count for $rule"
        }
    }
    Write-Host "adapter findings: $($adapterReport.summary.total) (high $($adapterReport.summary.high), medium $($adapterReport.summary.medium), low $($adapterReport.summary.low), info $($adapterReport.summary.info))"

    Write-Host "== adapter scan: single minified bundle =="
    $bundleJsonRel = 'benchmarks/raw/web-demo/bundle-scan.json'
    $bundleJson = Join-Path $rawDir 'bundle-scan.json'
    $bundleScan = Invoke-Capture -FilePath 'node' -Arguments @(
        'integrations/web/scan-web.mjs',
        'fixtures/web-demo/release/assets/app.3f9a2c7b.js',
        '--json', $bundleJsonRel,
        '--fail-on', 'medium'
    )
    Write-Utf8NoBom -Path (Join-Path $rawDir 'adapter-bundle-scan-output.txt') -Text ((Scrub-Text $bundleScan.Output $work) + "`n")
    if ($bundleScan.ExitCode -ne 1) { throw "expected single-bundle gate exit code 1, got $($bundleScan.ExitCode): $($bundleScan.Output)" }
    $bundleReport = Get-Content $bundleJson -Raw | ConvertFrom-Json
    if ($bundleReport.target_kind -ne 'js-bundle' -or $bundleReport.root_label -ne 'app.3f9a2c7b.js' -or $bundleReport.summary.total -ne 4 -or $bundleReport.summary.medium -ne 1 -or $bundleReport.summary.low -ne 2 -or $bundleReport.summary.info -ne 1) {
        throw "unexpected single-bundle report: $($bundleReport.summary | ConvertTo-Json -Compress)"
    }
    $bundleRules = Get-RuleCounts $bundleReport.findings

    Write-Host "== adapter scan: clean temp control (pass) =="
    $cleanDir = Join-Path $work 'clean-release'
    New-Item -ItemType Directory -Force -Path (Join-Path $cleanDir 'assets') | Out-Null
    Write-Utf8NoBom -Path (Join-Path $cleanDir 'index.html') -Text @'
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' https://cdn.example.invalid">
  <script src="https://cdn.example.invalid/lib.js" integrity="sha384-cleanfixture" crossorigin="anonymous"></script>
</head>
<body>
  <script src="assets/app.clean.js"></script>
</body>
</html>
'@
    Write-Utf8NoBom -Path (Join-Path $cleanDir 'assets\app.clean.js') -Text @'
async function loadQuote(seats) {
  const response = await fetch("/api/quote?seats=" + encodeURIComponent(seats));
  return response.json();
}
function renderQuote(quote) {
  const priceCents = quote.priceCents;
  const entitlement = quote.entitlement;
  return { priceCents, entitlement };
}
'@
    $cleanJsonRel = 'benchmarks/raw/web-demo/clean-scan.json'
    $cleanJson = Join-Path $rawDir 'clean-scan.json'
    $cleanScan = Invoke-Capture -FilePath 'node' -Arguments @(
        'integrations/web/scan-web.mjs',
        $cleanDir,
        '--json', $cleanJsonRel,
        '--fail-on', 'low'
    )
    Write-Utf8NoBom -Path (Join-Path $rawDir 'clean-scan-output.txt') -Text ((Scrub-Text $cleanScan.Output $work) + "`n")
    if ($cleanScan.ExitCode -ne 0) { throw "expected clean control exit code 0, got $($cleanScan.ExitCode): $($cleanScan.Output)" }
    $cleanReport = Get-Content $cleanJson -Raw | ConvertFrom-Json
    if ($cleanReport.target_kind -ne 'release-directory' -or $cleanReport.root_label -ne 'clean-release' -or $cleanReport.summary.total -ne 0) {
        throw "unexpected clean control report: $($cleanReport.summary | ConvertTo-Json -Compress)"
    }
    Write-Host "clean control findings: 0 (exit 0 at --fail-on low)"

    Write-Host "== nrea scan: fixture release =="
    $coreJsonRel = 'benchmarks/raw/web-demo/scan-release.json'
    $coreJson = Join-Path $rawDir 'scan-release.json'
    $coreScan = Invoke-Capture -FilePath $nrea -Arguments @(
        'scan', 'fixtures/web-demo/release', '--json', $coreJsonRel
    )
    Write-Utf8NoBom -Path (Join-Path $rawDir 'core-scan-output.txt') -Text ((Scrub-Text $coreScan.Output $work) + "`n")
    if ($coreScan.ExitCode -ne 1) { throw "expected nrea scan gate exit code 1, got $($coreScan.ExitCode): $($coreScan.Output)" }
    $coreReport = Get-Content $coreJson -Raw | ConvertFrom-Json
    if ($coreReport.summary.total -ne 12 -or $coreReport.summary.high -ne 5 -or $coreReport.summary.medium -ne 0 -or $coreReport.summary.low -ne 7 -or $coreReport.files_scanned -ne 13 -or $coreReport.total_bytes -ne 4135) {
        throw "unexpected core scan summary: $($coreReport.summary | ConvertTo-Json -Compress)"
    }
    $coreRules = Get-RuleCounts $coreReport.findings

    Write-Host "== nrea report: HTML dashboard =="
    $reportRun = Invoke-Capture -FilePath $nrea -Arguments @(
        'report',
        '--input', $coreJsonRel,
        '--format', 'html',
        '--output', 'benchmarks/results/web-demo-dashboard.html'
    )
    Write-Utf8NoBom -Path (Join-Path $rawDir 'report-output.txt') -Text ((Scrub-Text $reportRun.Output $work) + "`n")
    if ($reportRun.ExitCode -ne 0) { throw "nrea report failed: $($reportRun.Output)" }
    if (-not (Test-Path $dashboard)) { throw 'dashboard was not written' }

    Write-Host "== summary evidence =="
    $minifiedPath = Join-Path $fixtureRelease 'assets\app.3f9a2c7b.js'
    $readablePath = Join-Path $fixtureRelease 'assets\app.7c1d9e42.js'
    $mapPath = Join-Path $fixtureRelease 'assets\app.3f9a2c7b.js.map'
    $vendorPath = Join-Path $fixtureRelease 'assets\vendor.development.js'
    $swPath = Join-Path $fixtureRelease 'sw.js'
    $indexPath = Join-Path $fixtureRelease 'index.html'
    $envPath = Join-Path $fixtureRelease '.env'
    $fixtureFiles = @(Get-ChildItem -Path $fixtureRelease -Recurse -File)
    $fixtureBytes = ($fixtureFiles | Measure-Object -Property Length -Sum).Sum
    $summary = [ordered]@{
        schema_version = '1.0'
        label = 'MEASURED'
        note = 'First-party synthetic web release fixture; adapter is experimental; no real web application, network, paid service, or execution of scanned files was involved.'
        generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        toolchain = [ordered]@{
            node = $nodeVersion
            nrea = $coreReport.tool.version
        }
        fixture = [ordered]@{
            release_path = 'fixtures/web-demo/release'
            tree_sha256 = $treeHash1
            rebuild_idempotent = ($treeHash1 -eq $treeHash2)
            files_total = $fixtureFiles.Count
            total_bytes = [int]$fixtureBytes
            index_html = [ordered]@{ path = 'index.html'; bytes = (Get-FixtureFile 'index.html').Length; sha256 = (Get-FileSha256 $indexPath) }
            minified_bundle = [ordered]@{
                path = 'assets/app.3f9a2c7b.js'
                bytes = (Get-FixtureFile 'assets/app.3f9a2c7b.js').Length
                sha256 = (Get-FileSha256 $minifiedPath)
                classification = $bundleReport.bundles[0].classification
                lines = $bundleReport.bundles[0].lines
                max_line_length = $bundleReport.bundles[0].max_line_length
            }
            readable_bundle = [ordered]@{
                path = 'assets/app.7c1d9e42.js'
                bytes = (Get-FixtureFile 'assets/app.7c1d9e42.js').Length
                sha256 = (Get-FileSha256 $readablePath)
                classification = $adapterReport.bundles[1].classification
                lines = $adapterReport.bundles[1].lines
                max_line_length = $adapterReport.bundles[1].max_line_length
            }
            source_map = [ordered]@{
                path = 'assets/app.3f9a2c7b.js.map'
                bytes = (Get-FixtureFile 'assets/app.3f9a2c7b.js.map').Length
                sha256 = (Get-FileSha256 $mapPath)
                sources = $adapterReport.source_maps[0].sources
                sources_content_entries = $adapterReport.source_maps[0].sources_content_entries
                sources_content_bytes = $adapterReport.source_maps[0].sources_content_bytes
            }
            development_vendor = [ordered]@{
                path = 'assets/vendor.development.js'
                bytes = (Get-FixtureFile 'assets/vendor.development.js').Length
                sha256 = (Get-FileSha256 $vendorPath)
            }
            service_worker = [ordered]@{
                path = 'sw.js'
                bytes = (Get-FixtureFile 'sw.js').Length
                sha256 = (Get-FileSha256 $swPath)
            }
            synthetic_env = [ordered]@{
                path = '.env'
                bytes = (Get-FixtureFile '.env').Length
                sha256 = (Get-FileSha256 $envPath)
                generated_gitignored_placeholder = $true
            }
        }
        fixture_self_test = [ordered]@{
            command = 'node fixtures/web-demo/fixture-self-test.mjs'
            exit_code = $selfTest.ExitCode
            checks_passed = $selfPassed
            checks_total = $selfTotal
            passed = ($selfTest.ExitCode -eq 0 -and $selfPassed -eq $selfTotal)
        }
        adapter_tests = [ordered]@{
            command = 'node --test integrations/web/scan-web.test.mjs'
            total = $testTotal
            passed = $testPassed
            failed = $testFailed
            exit_code = $adapterTests.ExitCode
        }
        adapter_release_scan = [ordered]@{
            tool = $adapterReport.tool.name
            version = $adapterReport.tool.version
            experimental = $adapterReport.experimental
            files_found = $adapterReport.files.files_found
            files_scanned = $adapterReport.files.files_scanned
            js_files_found = $adapterReport.files.js_files_found
            js_files_scanned = $adapterReport.files.js_files_scanned
            js_bytes_scanned = $adapterReport.files.js_bytes_scanned
            bundles_minified = $adapterReport.files.bundles_minified
            bundles_readable = $adapterReport.files.bundles_readable
            source_maps_found = $adapterReport.files.source_maps_found
            source_maps_inspected = $adapterReport.files.source_maps_inspected
            text_files_scanned = $adapterReport.files.text.files_scanned
            text_bytes_scanned = $adapterReport.files.text.bytes_scanned
            findings_total = $adapterReport.summary.total
            summary = $adapterReport.summary
            findings_by_rule = $adapterRules
            gate = [ordered]@{ fail_on = 'high'; exit_code = $adapterScan.ExitCode }
        }
        adapter_bundle_scan = [ordered]@{
            target_kind = $bundleReport.target_kind
            root_label = $bundleReport.root_label
            bytes = $bundleReport.bundles[0].bytes
            classification = $bundleReport.bundles[0].classification
            findings_total = $bundleReport.summary.total
            summary = $bundleReport.summary
            findings_by_rule = $bundleRules
            gate = [ordered]@{ fail_on = 'medium'; exit_code = $bundleScan.ExitCode }
        }
        adapter_clean_scan = [ordered]@{
            target_kind = $cleanReport.target_kind
            root_label = $cleanReport.root_label
            files_scanned = $cleanReport.files.files_scanned
            findings_total = $cleanReport.summary.total
            summary = $cleanReport.summary
            gate = [ordered]@{ fail_on = 'low'; exit_code = $cleanScan.ExitCode }
        }
        core_scan_release = [ordered]@{
            tool = $coreReport.tool.name
            version = $coreReport.tool.version
            profile = $coreReport.profile
            root_label = $coreReport.root_label
            files_scanned = $coreReport.files_scanned
            total_bytes = $coreReport.total_bytes
            findings_total = $coreReport.summary.total
            summary = $coreReport.summary
            findings_by_rule = $coreRules
            exit_code = $coreScan.ExitCode
        }
        temp_dirs_removed = $false
    }
} finally {
    if (Test-Path $work) { Remove-Item -Recurse -Force $work }
}
if (Test-Path $work) { throw "temp directory was not removed: $work" }
$summary.temp_dirs_removed = $true
$summaryPath = Join-Path $rawDir 'summary.json'
Write-Utf8NoBom -Path $summaryPath -Text (($summary | ConvertTo-Json -Depth 10) + "`n")

Write-Host "== raw evidence path hygiene =="
$userPathPattern = '(?i)C:[\\/]+Users[\\/]+(?!Public\b)[A-Za-z0-9._-]+[\\/]'
$anyDrivePath = '(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/]'
$evidenceFiles = @(Get-ChildItem -Path $rawDir -File) + @(Get-Item -Path $dashboard)
$badFiles = @()
foreach ($file in $evidenceFiles) {
    $content = Get-Content -Path $file.FullName -Raw
    if ($content -match $userPathPattern) { $badFiles += "$($file.Name) (user path)" }
    if ($content -match $anyDrivePath) { $badFiles += "$($file.Name) (drive path)" }
    if ($content.Contains($work)) { $badFiles += "$($file.Name) (temp path)" }
    if ($content.Contains($root)) { $badFiles += "$($file.Name) (repo path)" }
    if ($content -match 'DEMO_ONLY_NOT_A_REAL_SECRET_\d{4}') { $badFiles += "$($file.Name) (synthetic secret value)" }
    if ($content -match 'SYNTHETIC_SOURCES_CONTENT_DO_NOT_ECHO_2026') { $badFiles += "$($file.Name) (source-map content sentinel)" }
    if ([regex]::Matches($content, [regex]::Escape('<path>')).Count -gt 20) { $badFiles += "$($file.Name) (garbled path scrub)" }
}
if ($badFiles.Count -gt 0) {
    throw "evidence contains local absolute/temp/repo paths or secret/source-map values: $($badFiles -join ', ')"
}
Write-Host "no absolute/temp/repo paths or synthetic secret/source-map values in evidence ($($evidenceFiles.Count) files)"
Write-Host "== web e2e done =="
