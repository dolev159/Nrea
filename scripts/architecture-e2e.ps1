# Secure Architecture assessment end-to-end on the first-party synthetic fixture.
# Experimental adapter: verifies deterministic fixture rebuild, runs the fixture
# self-test, adapter tests, adapter scans of insecure/secure fixtures, core
# `nrea scan` + `nrea report`, and writes raw evidence under
# benchmarks/raw/architecture-demo/ plus
# benchmarks/results/architecture-demo-dashboard.html.
# No real application, network calls, paid services, or execution of scanned
# files is involved. Temporary directories are removed and asserted gone.
#
# Usage (from repo root): powershell -ExecutionPolicy Bypass -File scripts/architecture-e2e.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$rawDir = Join-Path $root "benchmarks\raw\architecture-demo"
$resultsDir = Join-Path $root "benchmarks\results"
$dashboard = Join-Path $resultsDir "architecture-demo-dashboard.html"
$fixtureDir = Join-Path $root "fixtures\architecture-demo"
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
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("nrea-architecture-e2e-" + [guid]::NewGuid().ToString("N"))

try {
    Write-Host "== fixture build idempotence =="
    $build1 = Invoke-Capture -FilePath 'node' -Arguments @('fixtures/architecture-demo/build-fixture.mjs')
    if ($build1.ExitCode -ne 0) { throw "build-fixture.mjs failed: $($build1.Output)" }
    $treeHash1 = Get-TreeDigest $fixtureDir
    $build2 = Invoke-Capture -FilePath 'node' -Arguments @('fixtures/architecture-demo/build-fixture.mjs')
    if ($build2.ExitCode -ne 0) { throw "second build-fixture.mjs failed: $($build2.Output)" }
    $treeHash2 = Get-TreeDigest $fixtureDir
    if ($treeHash1 -ne $treeHash2) { throw "build-fixture.mjs is not idempotent: $treeHash1 != $treeHash2" }
    $buildText = "tree sha256: $treeHash1 (rebuild idempotent)`n$($build1.Output)`n"
    Write-Utf8NoBom -Path (Join-Path $rawDir 'build-idempotence.txt') -Text (Scrub-Text $buildText $work)
    Write-Host "fixture tree sha256 $treeHash1 (rebuild idempotent)"

    Write-Host "== fixture self-test =="
    $selfTest = Invoke-Capture -FilePath 'node' -Arguments @('fixtures/architecture-demo/fixture-self-test.mjs')
    $selfTestText = Scrub-Text $selfTest.Output $work
    Write-Utf8NoBom -Path (Join-Path $rawDir 'fixture-self-test.txt') -Text ($selfTestText + "`n")
    $selfMatch = [regex]::Match($selfTestText, 'fixture architecture-demo self-test:\s+(\d+)/(\d+) checks passed')
    if ($selfTest.ExitCode -ne 0 -or -not $selfMatch.Success) {
        throw "fixture self-test failed (exit $($selfTest.ExitCode)): $selfTestText"
    }
    $selfPassed = [int]$selfMatch.Groups[1].Value
    $selfTotal = [int]$selfMatch.Groups[2].Value
    if ($selfPassed -ne $selfTotal -or $selfTotal -lt 9) {
        throw "unexpected fixture self-test result: $selfPassed/$selfTotal"
    }
    Write-Host "fixture self-test: $selfPassed/$selfTotal passed"

    Write-Host "== adapter tests =="
    $adapterTests = Invoke-Capture -FilePath 'node' -Arguments @('--test', 'integrations/architecture/scan-architecture.test.mjs')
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

    Write-Host "== adapter scan: insecure fixture =="
    $insecureJsonRel = 'benchmarks/raw/architecture-demo/insecure-scan.json'
    $insecureJson = Join-Path $rawDir 'insecure-scan.json'
    $insecureScan = Invoke-Capture -FilePath 'node' -Arguments @(
        'integrations/architecture/scan-architecture.mjs',
        'fixtures/architecture-demo/insecure',
        '--json', $insecureJsonRel,
        '--fail-on', 'high'
    )
    Write-Utf8NoBom -Path (Join-Path $rawDir 'insecure-scan-output.txt') -Text ((Scrub-Text $insecureScan.Output $work) + "`n")
    if ($insecureScan.ExitCode -ne 1) { throw "expected insecure adapter gate exit code 1, got $($insecureScan.ExitCode): $($insecureScan.Output)" }
    $insecureReport = Get-Content $insecureJson -Raw | ConvertFrom-Json
    if ($insecureReport.root_label -ne 'insecure' -or $insecureReport.target_kind -ne 'source-directory' -or $insecureReport.experimental -ne $true) {
        throw "unexpected insecure report metadata"
    }
    if ($insecureReport.summary.total -ne 4 -or $insecureReport.summary.critical -ne 0 -or $insecureReport.summary.high -ne 4 -or $insecureReport.summary.medium -ne 0 -or $insecureReport.summary.low -ne 0 -or $insecureReport.summary.info -ne 0) {
        throw "unexpected insecure adapter summary: $($insecureReport.summary | ConvertTo-Json -Compress)"
    }
    if ($insecureReport.files.files_found -ne 4 -or $insecureReport.files.files_scanned -ne 4 -or $insecureReport.files.source_files_scanned -ne 4 -or $insecureReport.files.client_source_files -ne 4 -or $insecureReport.files.server_source_files -ne 0 -or $insecureReport.files.text.files_scanned -ne 4) {
        throw "unexpected insecure adapter file counts"
    }
    if ($insecureReport.architecture.server_authority_evidence -ne $false -or $insecureReport.architecture.client_only_sensitive_logic -ne $true -or $insecureReport.architecture.thin_client -ne $false) {
        throw "unexpected insecure architecture assessment"
    }
    $insecureRules = Get-RuleCounts $insecureReport.findings
    $expectedInsecureRules = [ordered]@{
        'NREA-ARCHA-001' = 1; 'NREA-ARCHA-002' = 1; 'NREA-ARCHA-003' = 1; 'NREA-ARCHA-004' = 1
    }
    foreach ($rule in $expectedInsecureRules.Keys) {
        if (-not $insecureRules.Contains($rule) -or [int]$insecureRules[$rule] -ne [int]$expectedInsecureRules[$rule]) {
            throw "unexpected insecure adapter rule count for $rule"
        }
    }
    Write-Host "insecure findings: $($insecureReport.summary.total) (high $($insecureReport.summary.high))"

    Write-Host "== adapter scan: secure fixture =="
    $secureJsonRel = 'benchmarks/raw/architecture-demo/secure-scan.json'
    $secureJson = Join-Path $rawDir 'secure-scan.json'
    $secureScan = Invoke-Capture -FilePath 'node' -Arguments @(
        'integrations/architecture/scan-architecture.mjs',
        'fixtures/architecture-demo/secure',
        '--json', $secureJsonRel,
        '--fail-on', 'high'
    )
    Write-Utf8NoBom -Path (Join-Path $rawDir 'secure-scan-output.txt') -Text ((Scrub-Text $secureScan.Output $work) + "`n")
    if ($secureScan.ExitCode -ne 0) { throw "expected secure adapter gate exit code 0, got $($secureScan.ExitCode): $($secureScan.Output)" }
    $secureReport = Get-Content $secureJson -Raw | ConvertFrom-Json
    if ($secureReport.root_label -ne 'secure' -or $secureReport.target_kind -ne 'source-directory' -or $secureReport.experimental -ne $true) {
        throw "unexpected secure report metadata"
    }
    if ($secureReport.summary.total -ne 1 -or $secureReport.summary.critical -ne 0 -or $secureReport.summary.high -ne 0 -or $secureReport.summary.medium -ne 0 -or $secureReport.summary.low -ne 0 -or $secureReport.summary.info -ne 1) {
        throw "unexpected secure adapter summary: $($secureReport.summary | ConvertTo-Json -Compress)"
    }
    if ($secureReport.files.files_found -ne 2 -or $secureReport.files.files_scanned -ne 2 -or $secureReport.files.source_files_scanned -ne 2 -or $secureReport.files.client_source_files -ne 1 -or $secureReport.files.server_source_files -ne 1 -or $secureReport.files.text.files_scanned -ne 2) {
        throw "unexpected secure adapter file counts"
    }
    if ($secureReport.architecture.server_authority_evidence -ne $true -or $secureReport.architecture.client_only_sensitive_logic -ne $false -or $secureReport.architecture.thin_client -ne $true) {
        throw "unexpected secure architecture assessment"
    }
    if (@($secureReport.architecture.server_components).Count -ne 1 -or $secureReport.architecture.server_components[0] -ne 'server/quote-server.js' -or [int]$secureReport.architecture.client_api_call_markers -lt 1) {
        throw "unexpected secure server/client architecture evidence"
    }
    $secureRules = Get-RuleCounts $secureReport.findings
    if (-not $secureRules.Contains('NREA-ARCHA-006') -or [int]$secureRules['NREA-ARCHA-006'] -ne 1) {
        throw "missing secure server-authority positive signal"
    }
    if (-not ($secureReport.notes -join "`n").Contains('paired server-side component(s) detected')) {
        throw "missing secure positive server-authority note"
    }
    Write-Host "secure findings: $($secureReport.summary.total) (high $($secureReport.summary.high), info $($secureReport.summary.info))"

    Write-Host "== nrea scan: insecure fixture =="
    $coreJsonRel = 'benchmarks/raw/architecture-demo/core-scan-insecure.json'
    $coreJson = Join-Path $rawDir 'core-scan-insecure.json'
    $coreScan = Invoke-Capture -FilePath $nrea -Arguments @(
        'scan', 'fixtures/architecture-demo/insecure', '--json', $coreJsonRel
    )
    Write-Utf8NoBom -Path (Join-Path $rawDir 'core-scan-output.txt') -Text ((Scrub-Text $coreScan.Output $work) + "`n")
    if ($coreScan.ExitCode -ne 0) { throw "unexpected nrea scan exit code $($coreScan.ExitCode): $($coreScan.Output)" }
    $coreReport = Get-Content $coreJson -Raw | ConvertFrom-Json
    if ($coreReport.summary.total -ne 2 -or $coreReport.summary.high -ne 0 -or $coreReport.summary.medium -ne 0 -or $coreReport.summary.low -ne 2 -or $coreReport.summary.info -ne 0 -or $coreReport.files_scanned -ne 4 -or $coreReport.total_bytes -ne 2696) {
        throw "unexpected core scan summary: $($coreReport.summary | ConvertTo-Json -Compress)"
    }
    $coreRules = Get-RuleCounts $coreReport.findings
    if (-not $coreRules.Contains('NREA-INT-001') -or [int]$coreRules['NREA-INT-001'] -ne 1 -or -not $coreRules.Contains('NREA-ARCH-001') -or [int]$coreRules['NREA-ARCH-001'] -ne 1) {
        throw "unexpected core rule counts"
    }
    Write-Host "core findings: $($coreReport.summary.total) (low $($coreReport.summary.low))"

    Write-Host "== nrea report: HTML dashboard =="
    $reportRun = Invoke-Capture -FilePath $nrea -Arguments @(
        'report',
        '--input', $coreJsonRel,
        '--format', 'html',
        '--output', 'benchmarks/results/architecture-demo-dashboard.html'
    )
    Write-Utf8NoBom -Path (Join-Path $rawDir 'report-output.txt') -Text ((Scrub-Text $reportRun.Output $work) + "`n")
    if ($reportRun.ExitCode -ne 0) { throw "nrea report failed: $($reportRun.Output)" }
    if (-not (Test-Path $dashboard)) { throw 'dashboard was not written' }

    Write-Host "== summary evidence =="
    $fixtureSourceFiles = @(Get-ChildItem -Path (Join-Path $fixtureDir 'insecure'), (Join-Path $fixtureDir 'secure') -Recurse -File)
    $fixtureSourceBytes = [int](($fixtureSourceFiles | Measure-Object -Property Length -Sum).Sum)
    $summary = [ordered]@{
        schema_version = '1.0'
        label = 'MEASURED'
        note = 'First-party synthetic architecture-assessment fixture; adapter is experimental; no real application, network, paid service, or execution of scanned files was involved.'
        generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        toolchain = [ordered]@{
            node = $nodeVersion
            nrea = $coreReport.tool.version
        }
        fixture = [ordered]@{
            path = 'fixtures/architecture-demo'
            tree_sha256 = $treeHash1
            rebuild_idempotent = ($treeHash1 -eq $treeHash2)
            files_total = $fixtureSourceFiles.Count
            total_bytes = $fixtureSourceBytes
        }
        fixture_self_test = [ordered]@{
            command = 'node fixtures/architecture-demo/fixture-self-test.mjs'
            exit_code = $selfTest.ExitCode
            checks_passed = $selfPassed
            checks_total = $selfTotal
            passed = ($selfTest.ExitCode -eq 0 -and $selfPassed -eq $selfTotal)
        }
        adapter_tests = [ordered]@{
            command = 'node --test integrations/architecture/scan-architecture.test.mjs'
            total = $testTotal
            passed = $testPassed
            failed = $testFailed
            exit_code = $adapterTests.ExitCode
        }
        adapter_insecure_scan = [ordered]@{
            tool = $insecureReport.tool.name
            version = $insecureReport.tool.version
            experimental = $insecureReport.experimental
            limits = $insecureReport.limits
            files_found = $insecureReport.files.files_found
            files_scanned = $insecureReport.files.files_scanned
            source_files_scanned = $insecureReport.files.source_files_scanned
            client_source_files = $insecureReport.files.client_source_files
            server_source_files = $insecureReport.files.server_source_files
            text_files_scanned = $insecureReport.files.text.files_scanned
            text_bytes_scanned = $insecureReport.files.text.bytes_scanned
            architecture = $insecureReport.architecture
            findings_total = $insecureReport.summary.total
            summary = $insecureReport.summary
            findings_by_rule = $insecureRules
            gate = [ordered]@{ fail_on = 'high'; exit_code = $insecureScan.ExitCode }
        }
        adapter_secure_scan = [ordered]@{
            tool = $secureReport.tool.name
            version = $secureReport.tool.version
            experimental = $secureReport.experimental
            limits = $secureReport.limits
            files_found = $secureReport.files.files_found
            files_scanned = $secureReport.files.files_scanned
            source_files_scanned = $secureReport.files.source_files_scanned
            client_source_files = $secureReport.files.client_source_files
            server_source_files = $secureReport.files.server_source_files
            text_files_scanned = $secureReport.files.text.files_scanned
            text_bytes_scanned = $secureReport.files.text.bytes_scanned
            architecture = $secureReport.architecture
            findings_total = $secureReport.summary.total
            summary = $secureReport.summary
            findings_by_rule = $secureRules
            gate = [ordered]@{ fail_on = 'high'; exit_code = $secureScan.ExitCode }
        }
        core_scan_insecure = [ordered]@{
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
        dashboard = [ordered]@{
            path = 'benchmarks/results/architecture-demo-dashboard.html'
            bytes = (Get-Item -Path $dashboard).Length
            source = 'core-scan-insecure.json'
        }
        temp_dirs_removed = $false
    }
} finally {
    if (Test-Path $work) { Remove-Item -Recurse -Force $work }
}
if (Test-Path $work) { throw "temp directory was not removed: $work" }
$summary.temp_dirs_removed = $true
$summaryPath = Join-Path $rawDir 'summary.json'
Write-Utf8NoBom -Path $summaryPath -Text (($summary | ConvertTo-Json -Depth 12) + "`n")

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
    if ($content -match 'DEMO_ONLY_ADMIN_PASSWORD_NOT_REAL_\d{4}') { $badFiles += "$($file.Name) (synthetic admin value)" }
    if ($content -match 'DEMO_ONLY_SIGNING_KEY_NOT_REAL_\d{4}') { $badFiles += "$($file.Name) (synthetic signing value)" }
}
if ($badFiles.Count -gt 0) {
    throw "evidence contains local absolute/temp/repo paths or synthetic secret values: $($badFiles -join ', ')"
}
Write-Host "no absolute/temp/repo paths or synthetic secret values in evidence ($($evidenceFiles.Count) files)"
Write-Host "== architecture e2e done =="
