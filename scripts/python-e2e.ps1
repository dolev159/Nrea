# Python release-auditing end-to-end on the first-party synthetic fixture.
# Experimental adapter: builds fixtures/python-demo/release deterministically,
# runs the fixture self-test, adapter tests, adapter scans (release tree, single
# .pyc, corrupt .pyc fail-closed), core `nrea scan` + `nrea report`, and writes
# raw evidence under benchmarks/raw/python-demo/ plus
# benchmarks/results/python-demo-dashboard.html. No real Python app, network
# calls, paid services, or code execution of scanned files is involved.
#
# Usage (from repo root): powershell -ExecutionPolicy Bypass -File scripts/python-e2e.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$rawDir = Join-Path $root "benchmarks\raw\python-demo"
$resultsDir = Join-Path $root "benchmarks\results"
$dashboard = Join-Path $resultsDir "python-demo-dashboard.html"
$fixtureDir = Join-Path $root "fixtures\python-demo"
$fixtureRelease = Join-Path $fixtureDir "release"
$fixtureBuild = Join-Path $fixtureDir "build_fixture.py"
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

if (-not (Get-Command python -ErrorAction SilentlyContinue)) { throw 'python was not found on PATH' }
if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw 'node was not found on PATH' }
if (-not (Test-Path $fixtureBuild)) { throw "missing fixture build script: $fixtureBuild" }
if (-not (Test-Path $nrea)) {
    Write-Host "== build nrea (release) =="
    & cargo build --release -p nrea-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
}

if (Test-Path $rawDir) { Remove-Item -Recurse -Force $rawDir }
New-Item -ItemType Directory -Force -Path $rawDir, $resultsDir | Out-Null

$pythonVersion = (Invoke-Capture -FilePath 'python' -Arguments @('--version')).Output
$nodeVersion = (Invoke-Capture -FilePath 'node' -Arguments @('--version')).Output
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("nrea-python-e2e-" + [guid]::NewGuid().ToString("N"))

try {
    Write-Host "== fixture build idempotence =="
    $build1 = Invoke-Capture -FilePath 'python' -Arguments @('fixtures/python-demo/build_fixture.py')
    if ($build1.ExitCode -ne 0) { throw "build_fixture.py failed: $($build1.Output)" }
    $treeHash1 = Get-TreeDigest $fixtureRelease
    $rootPycPath = Join-Path $fixtureRelease 'pricing_engine.pyc'
    $cachePycPath = @(Get-ChildItem -Path (Join-Path $fixtureRelease '__pycache__') -Filter 'pricing_engine.*.pyc' -File)
    if ($cachePycPath.Count -ne 1) { throw "expected exactly one cache pyc, found $($cachePycPath.Count)" }
    $cachePycPath = $cachePycPath[0].FullName
    $rootPycHash = (Get-FileHash -Algorithm SHA256 -Path $rootPycPath).Hash.ToLowerInvariant()
    $cachePycHash = (Get-FileHash -Algorithm SHA256 -Path $cachePycPath).Hash.ToLowerInvariant()

    $build2 = Invoke-Capture -FilePath 'python' -Arguments @('fixtures/python-demo/build_fixture.py')
    if ($build2.ExitCode -ne 0) { throw "second build_fixture.py failed: $($build2.Output)" }
    $treeHash2 = Get-TreeDigest $fixtureRelease
    if ($treeHash1 -ne $treeHash2) { throw "build_fixture.py is not idempotent: $treeHash1 != $treeHash2" }
    $buildText = "tree sha256: $treeHash1 (rebuild idempotent)`n$($build1.Output)`n"
    Write-Utf8NoBom -Path (Join-Path $rawDir 'build-idempotence.txt') -Text (Scrub-Text $buildText $work)
    Write-Host "release tree sha256 $treeHash1 (rebuild idempotent)"

    Write-Host "== fixture self-test =="
    $selfTest = Invoke-Capture -FilePath 'python' -Arguments @('fixtures/python-demo/release/app.py', '--self-test')
    $selfTestText = Scrub-Text $selfTest.Output $work
    Write-Utf8NoBom -Path (Join-Path $rawDir 'fixture-self-test.txt') -Text ($selfTestText + "`n")
    if ($selfTest.ExitCode -ne 0 -or $selfTestText -notmatch 'self-test: 10/10 checks passed') {
        throw "fixture self-test failed (exit $($selfTest.ExitCode)): $selfTestText"
    }

    Write-Host "== adapter tests =="
    $adapterTests = Invoke-Capture -FilePath 'node' -Arguments @('--test', 'integrations/python/scan-python.test.mjs')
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
    if ($testFailed -ne 0 -or $testPassed -ne $testTotal -or $testTotal -lt 10) {
        throw "unexpected adapter test summary: total=$testTotal pass=$testPassed fail=$testFailed"
    }
    Write-Host "adapter tests: $testPassed/$testTotal passed"

    Write-Host "== adapter scan: fixture release =="
    $adapterJsonRel = 'benchmarks/raw/python-demo/adapter-scan.json'
    $adapterJson = Join-Path $rawDir 'adapter-scan.json'
    $adapterScan = Invoke-Capture -FilePath 'node' -Arguments @(
        'integrations/python/scan-python.mjs',
        'fixtures/python-demo/release',
        '--json', $adapterJsonRel,
        '--fail-on', 'high'
    )
    Write-Utf8NoBom -Path (Join-Path $rawDir 'adapter-scan-output.txt') -Text ((Scrub-Text $adapterScan.Output $work) + "`n")
    if ($adapterScan.ExitCode -ne 1) { throw "expected adapter gate exit code 1, got $($adapterScan.ExitCode): $($adapterScan.Output)" }
    $adapterReport = Get-Content $adapterJson -Raw | ConvertFrom-Json
    if ($adapterReport.summary.total -ne 18 -or $adapterReport.summary.high -ne 6 -or $adapterReport.summary.medium -ne 5 -or $adapterReport.summary.low -ne 2 -or $adapterReport.summary.info -ne 5) {
        throw "unexpected adapter summary: $($adapterReport.summary | ConvertTo-Json -Compress)"
    }
    if ($adapterReport.files.pyc_files_inspected -ne 2 -or $adapterReport.pyc.Count -ne 2) {
        throw "unexpected adapter pyc counts"
    }
    $adapterRules = Get-RuleCounts $adapterReport.findings
    Write-Host "adapter findings: $($adapterReport.summary.total) (high $($adapterReport.summary.high), medium $($adapterReport.summary.medium), low $($adapterReport.summary.low), info $($adapterReport.summary.info))"

    Write-Host "== adapter scan: single .pyc =="
    $pycJsonRel = 'benchmarks/raw/python-demo/pyc-scan.json'
    $pycJson = Join-Path $rawDir 'pyc-scan.json'
    $pycScan = Invoke-Capture -FilePath 'node' -Arguments @(
        'integrations/python/scan-python.mjs',
        'fixtures/python-demo/release/pricing_engine.pyc',
        '--json', $pycJsonRel,
        '--fail-on', 'medium'
    )
    Write-Utf8NoBom -Path (Join-Path $rawDir 'pyc-scan-output.txt') -Text ((Scrub-Text $pycScan.Output $work) + "`n")
    if ($pycScan.ExitCode -ne 1) { throw "expected single-pyc gate exit code 1, got $($pycScan.ExitCode): $($pycScan.Output)" }
    $pycReport = Get-Content $pycJson -Raw | ConvertFrom-Json
    if ($pycReport.target_kind -ne 'pyc-file' -or $pycReport.summary.medium -ne 1 -or $pycReport.summary.info -ne 1) {
        throw "unexpected single-pyc report: $($pycReport.summary | ConvertTo-Json -Compress)"
    }
    $pycPatterns = @($pycReport.pyc[0].strings.path_patterns) -join ','
    if ($pycPatterns -notmatch 'posix-home' -or $pycPatterns -notmatch 'workspace-build') {
        throw "expected posix-home and workspace-build path patterns, got: $pycPatterns"
    }
    $pycRules = Get-RuleCounts $pycReport.findings

    Write-Host "== adapter scan: corrupt .pyc fail-closed (temp) =="
    $corruptDir = Join-Path $work 'corrupt-release'
    New-Item -ItemType Directory -Force -Path $corruptDir | Out-Null
    [System.IO.File]::WriteAllBytes((Join-Path $corruptDir 'broken.pyc'), [byte[]](0x4e, 0x4f, 0x50, 0x45))
    $corruptJsonRel = 'benchmarks/raw/python-demo/corrupt-pyc-scan.json'
    $corruptJson = Join-Path $rawDir 'corrupt-pyc-scan.json'
    $corruptScan = Invoke-Capture -FilePath 'node' -Arguments @(
        'integrations/python/scan-python.mjs',
        $corruptDir,
        '--json', $corruptJsonRel,
        '--fail-on', 'high'
    )
    Write-Utf8NoBom -Path (Join-Path $rawDir 'corrupt-pyc-scan-output.txt') -Text ((Scrub-Text $corruptScan.Output $work) + "`n")
    if ($corruptScan.ExitCode -ne 1) { throw "expected corrupt-pyc fail-closed exit code 1, got $($corruptScan.ExitCode): $($corruptScan.Output)" }
    $corruptReport = Get-Content $corruptJson -Raw | ConvertFrom-Json
    if ($corruptReport.summary.high -ne 1 -or $corruptReport.pyc[0].status -ne 'uninspected') {
        throw "corrupt pyc was not fail-closed: $($corruptReport.summary | ConvertTo-Json -Compress)"
    }
    $corruptRules = Get-RuleCounts $corruptReport.findings

    Write-Host "== nrea scan: fixture release =="
    $coreJsonRel = 'benchmarks/raw/python-demo/scan-release.json'
    $coreJson = Join-Path $rawDir 'scan-release.json'
    $coreScan = Invoke-Capture -FilePath $nrea -Arguments @(
        'scan', 'fixtures/python-demo/release', '--json', $coreJsonRel
    )
    Write-Utf8NoBom -Path (Join-Path $rawDir 'core-scan-output.txt') -Text ((Scrub-Text $coreScan.Output $work) + "`n")
    if ($coreScan.ExitCode -ne 1) { throw "expected nrea scan gate exit code 1, got $($coreScan.ExitCode): $($coreScan.Output)" }
    $coreReport = Get-Content $coreJson -Raw | ConvertFrom-Json
    if ($coreReport.summary.total -ne 9 -or $coreReport.summary.high -ne 7 -or $coreReport.summary.medium -ne 1 -or $coreReport.summary.low -ne 1) {
        throw "unexpected core scan summary: $($coreReport.summary | ConvertTo-Json -Compress)"
    }
    $coreRules = Get-RuleCounts $coreReport.findings

    Write-Host "== nrea report: HTML dashboard =="
    $reportRun = Invoke-Capture -FilePath $nrea -Arguments @(
        'report',
        '--input', $coreJsonRel,
        '--format', 'html',
        '--output', 'benchmarks/results/python-demo-dashboard.html'
    )
    Write-Utf8NoBom -Path (Join-Path $rawDir 'report-output.txt') -Text ((Scrub-Text $reportRun.Output $work) + "`n")
    if ($reportRun.ExitCode -ne 0) { throw "nrea report failed: $($reportRun.Output)" }
    if (-not (Test-Path $dashboard)) { throw 'dashboard was not written' }

    Write-Host "== summary evidence =="
    $summary = [ordered]@{
        schema_version = '1.0'
        label = 'MEASURED'
        note = 'First-party synthetic Python release fixture; adapter is experimental; no real Python application, network, paid service, or execution of scanned files was involved.'
        generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        toolchain = [ordered]@{
            python = $pythonVersion
            node = $nodeVersion
            nrea = $coreReport.tool.version
        }
        fixture = [ordered]@{
            release_path = 'fixtures/python-demo/release'
            tree_sha256 = $treeHash1
            rebuild_idempotent = ($treeHash1 -eq $treeHash2)
            pricing_engine_pyc = [ordered]@{
                path = 'pricing_engine.pyc'
                bytes = (Get-Item $rootPycPath).Length
                sha256 = $rootPycHash
                magic_hex = $pycReport.pyc[0].magic_hex
                python_version = $pycReport.pyc[0].python_version
                invalidation_mode = $pycReport.pyc[0].invalidation_mode
                path_patterns = @($pycReport.pyc[0].strings.path_patterns)
            }
            cache_pyc = [ordered]@{
                path = ('__pycache__/' + (Split-Path -Leaf $cachePycPath))
                bytes = (Get-Item $cachePycPath).Length
                sha256 = $cachePycHash
            }
        }
        fixture_self_test = [ordered]@{
            command = 'python fixtures/python-demo/release/app.py --self-test'
            exit_code = $selfTest.ExitCode
            checks_passed = 10
            checks_total = 10
            passed = ($selfTest.ExitCode -eq 0 -and $selfTestText -match 'self-test: 10/10 checks passed')
        }
        adapter_tests = [ordered]@{
            command = 'node --test integrations/python/scan-python.test.mjs'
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
            pyc_files_found = $adapterReport.files.pyc_files_found
            pyc_files_inspected = $adapterReport.files.pyc_files_inspected
            pyc_bytes_inspected = $adapterReport.files.pyc_bytes_inspected
            text_files_scanned = $adapterReport.files.text.files_scanned
            text_bytes_scanned = $adapterReport.files.text.bytes_scanned
            findings_total = $adapterReport.summary.total
            summary = $adapterReport.summary
            findings_by_rule = $adapterRules
            gate = [ordered]@{ fail_on = 'high'; exit_code = $adapterScan.ExitCode }
        }
        adapter_single_pyc_scan = [ordered]@{
            target_kind = $pycReport.target_kind
            root_label = $pycReport.root_label
            findings_total = $pycReport.summary.total
            summary = $pycReport.summary
            findings_by_rule = $pycRules
            path_patterns = @($pycReport.pyc[0].strings.path_patterns)
            gate = [ordered]@{ fail_on = 'medium'; exit_code = $pycScan.ExitCode }
        }
        adapter_corrupt_pyc_scan = [ordered]@{
            findings_total = $corruptReport.summary.total
            summary = $corruptReport.summary
            findings_by_rule = $corruptRules
            status = $corruptReport.pyc[0].status
            fail_closed = ($corruptReport.summary.high -eq 1 -and $corruptReport.pyc[0].status -eq 'uninspected')
            gate = [ordered]@{ fail_on = 'high'; exit_code = $corruptScan.ExitCode }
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
    if ([regex]::Matches($content, [regex]::Escape('<path>')).Count -gt 20) { $badFiles += "$($file.Name) (garbled path scrub)" }
}
if ($badFiles.Count -gt 0) {
    throw "evidence contains local absolute/temp/repo paths or secret values: $($badFiles -join ', ')"
}
Write-Host "no absolute/temp/repo paths or synthetic secret values in evidence ($($evidenceFiles.Count) files)"
Write-Host "== python e2e done =="
