# Godot PCK release-auditing end-to-end on the first-party synthetic fixture.
# Runs the fixture build-idempotence check and self-test, `nrea scan` baseline,
# `nrea protect --output`, protected scan, `nrea verify`, a corrupt temp PCK
# fail-closed scan, and `nrea report` dashboard. Writes raw evidence under
# benchmarks/raw/godot-demo/ and benchmarks/results/godot-demo-dashboard.html.
# No Godot runtime, network calls, or paid services are required.
#
# Usage (from repo root): powershell -ExecutionPolicy Bypass -File scripts/godot-e2e.ps1
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$rawDir = Join-Path $root 'benchmarks\raw\godot-demo'
$resultsDir = Join-Path $root 'benchmarks\results'
$dashboard = Join-Path $resultsDir 'godot-demo-dashboard.html'
$fixtureRelease = Join-Path $root 'fixtures\godot-demo\release'
$fixtureBuild = Join-Path $root 'fixtures\godot-demo\build-pck.mjs'
$fixtureSelfTest = Join-Path $root 'fixtures\godot-demo\self-test.mjs'
$nrea = Join-Path $root 'target\release\nrea.exe'

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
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
    $Text = [regex]::Replace($Text, '[A-Za-z]:\\+Users\\+[^\\/"\s]+', '<user>', 'IgnoreCase')
    $Text = [regex]::Replace($Text, '[A-Za-z]:/+Users/+[^\\/"\s]+', '<user>', 'IgnoreCase')
    return $Text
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

# Build the release binary when missing or older than workspace sources.
$needsBuild = -not (Test-Path $nrea)
if (-not $needsBuild) {
    $binTime = (Get-Item $nrea).LastWriteTimeUtc
    $sourceFiles = @(Get-ChildItem -Path (Join-Path $root 'crates') -Recurse -File -Include '*.rs', 'Cargo.toml')
    $sourceFiles += @(Get-Item (Join-Path $root 'Cargo.toml'))
    $newest = ($sourceFiles | Measure-Object -Property LastWriteTimeUtc -Maximum).Maximum
    if ($newest -gt $binTime) { $needsBuild = $true }
}
if ($needsBuild) {
    Write-Host '== build nrea (release) =='
    & cargo build --release -p nrea-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
}
if (-not (Test-Path $nrea)) { throw 'target\release\nrea.exe missing after build' }
foreach ($required in @($fixtureBuild, $fixtureSelfTest, (Join-Path $fixtureRelease 'game.pck'))) {
    if (-not (Test-Path $required)) { throw "missing fixture path: $required" }
}
if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw 'node was not found on PATH' }

if (Test-Path $rawDir) { Remove-Item -Recurse -Force $rawDir }
New-Item -ItemType Directory -Force -Path $rawDir, $resultsDir | Out-Null

$work = Join-Path $env:TEMP ('nrea-godot-e2e-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $work | Out-Null

$marker = 'DEMO_ONLY_NOT_A_REAL_' + 'SECRET_0000'

try {
    Write-Host '== fixture build idempotence =='
    $b1 = Invoke-Capture -FilePath 'node' -Arguments @('fixtures/godot-demo/build-pck.mjs')
    if ($b1.ExitCode -ne 0) { throw "build-pck.mjs failed: $($b1.Output)" }
    $hash1 = (Get-FileHash -Path (Join-Path $fixtureRelease 'game.pck') -Algorithm SHA256).Hash.ToLowerInvariant()
    $b2 = Invoke-Capture -FilePath 'node' -Arguments @('fixtures/godot-demo/build-pck.mjs')
    if ($b2.ExitCode -ne 0) { throw "second build-pck.mjs failed: $($b2.Output)" }
    $hash2 = (Get-FileHash -Path (Join-Path $fixtureRelease 'game.pck') -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($hash1 -ne $hash2) { throw "build-pck.mjs is not idempotent: $hash1 != $hash2" }
    $pckItem = Get-Item (Join-Path $fixtureRelease 'game.pck')
    $buildText = "game.pck deterministic rebuild: PASS`nsha256: $hash1`nbytes: $($pckItem.Length)`n$($b1.Output)`n"
    Write-Utf8NoBom -Path (Join-Path $rawDir 'build-idempotence.txt') -Text (Scrub-Text $buildText $work)
    Write-Host "game.pck sha256 $hash1 (rebuild idempotent, $($pckItem.Length) bytes)"

    Write-Host '== fixture self-test =='
    $st = Invoke-Capture -FilePath 'node' -Arguments @('fixtures/godot-demo/self-test.mjs')
    $stText = Scrub-Text $st.Output $work
    Write-Utf8NoBom -Path (Join-Path $rawDir 'fixture-self-test.txt') -Text ($stText + "`n")
    if ($st.ExitCode -ne 0 -or $stText -notmatch 'PASS 15/15 checks') {
        throw "fixture self-test failed (exit $($st.ExitCode)): $stText"
    }

    Write-Host '== nrea scan: baseline fixture release =='
    $baselineJsonRel = 'benchmarks/raw/godot-demo/scan-baseline.json'
    $baselineJson = Join-Path $rawDir 'scan-baseline.json'
    $scanBase = Invoke-Capture -FilePath $nrea -Arguments @('scan', 'fixtures/godot-demo/release', '--json', $baselineJsonRel)
    Write-Utf8NoBom -Path (Join-Path $rawDir 'scan-baseline.txt') -Text ((Scrub-Text $scanBase.Output $work) + "`n")
    if ($scanBase.ExitCode -ne 1) {
        throw "expected baseline scan policy gate exit code 1, got $($scanBase.ExitCode): $($scanBase.Output)"
    }
    $baseline = Get-Content $baselineJson -Raw | ConvertFrom-Json
    if ($baseline.completeness.complete -ne $true) { throw 'valid fixture scan must be complete' }
    if ($baseline.summary.total -ne 11 -or $baseline.summary.high -ne 6 -or $baseline.summary.medium -ne 4 -or $baseline.summary.low -ne 1) {
        throw "unexpected baseline summary: $($baseline.summary | ConvertTo-Json -Compress)"
    }

    Write-Host '== nrea protect: stage protected release =='
    $protectedDir = Join-Path $work 'protected'
    $protectJsonRel = 'benchmarks/raw/godot-demo/protect.json'
    $protectJson = Join-Path $rawDir 'protect.json'
    $protectRes = Invoke-Capture -FilePath $nrea -Arguments @(
        'protect', 'fixtures/godot-demo/release',
        '--output', $protectedDir,
        '--json', $protectJsonRel
    )
    Write-Utf8NoBom -Path (Join-Path $rawDir 'protect.txt') -Text ((Scrub-Text $protectRes.Output $work) + "`n")
    if ($protectRes.ExitCode -ne 1) {
        throw "expected protect policy gate exit code 1 (PCK findings remain), got $($protectRes.ExitCode): $($protectRes.Output)"
    }
    $protect = Get-Content $protectJson -Raw | ConvertFrom-Json
    if ($protect.after_findings.total -ne 7 -or $protect.after_findings.high -ne 4 -or $protect.after_findings.medium -ne 3 -or $protect.after_findings.low -ne 0) {
        throw "unexpected protect after_findings: $($protect.after_findings | ConvertTo-Json -Compress)"
    }
    foreach ($loose in @('scripts/legacy_export_tool.py', 'config/dev.json', 'docs/design-notes.md')) {
        if (Test-Path (Join-Path $protectedDir $loose)) { throw "protect did not remove loose exposure $loose" }
    }
    $origHash = (Get-FileHash -Path (Join-Path $fixtureRelease 'game.pck') -Algorithm SHA256).Hash.ToLowerInvariant()
    $stagedHash = (Get-FileHash -Path (Join-Path $protectedDir 'game.pck') -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($origHash -ne $stagedHash) { throw 'protect must copy game.pck byte-for-byte' }

    Write-Host '== nrea scan: protected release =='
    $protectedJsonRel = 'benchmarks/raw/godot-demo/scan-protected.json'
    $protectedJson = Join-Path $rawDir 'scan-protected.json'
    $scanProt = Invoke-Capture -FilePath $nrea -Arguments @('scan', $protectedDir, '--json', $protectedJsonRel)
    Write-Utf8NoBom -Path (Join-Path $rawDir 'scan-protected.txt') -Text ((Scrub-Text $scanProt.Output $work) + "`n")
    if ($scanProt.ExitCode -ne 1) {
        throw "expected protected scan policy gate exit code 1, got $($scanProt.ExitCode): $($scanProt.Output)"
    }
    $protected = Get-Content $protectedJson -Raw | ConvertFrom-Json
    if ($protected.completeness.complete -ne $true) { throw 'protected scan must be complete' }
    if ($protected.summary.total -ne 7 -or $protected.summary.high -ne 4 -or $protected.summary.medium -ne 3) {
        throw "unexpected protected summary: $($protected.summary | ConvertTo-Json -Compress)"
    }

    Write-Host '== nrea verify: protected release =='
    $verifyJsonRel = 'benchmarks/raw/godot-demo/verify.json'
    $verifyJson = Join-Path $rawDir 'verify.json'
    $verifyRes = Invoke-Capture -FilePath $nrea -Arguments @('verify', $protectedDir, '--json', $verifyJsonRel)
    Write-Utf8NoBom -Path (Join-Path $rawDir 'verify.txt') -Text ((Scrub-Text $verifyRes.Output $work) + "`n")
    if ($verifyRes.ExitCode -ne 0) {
        throw "expected verify exit code 0, got $($verifyRes.ExitCode): $($verifyRes.Output)"
    }
    $verify = Get-Content $verifyJson -Raw | ConvertFrom-Json
    if ($verify.ok -ne $true) { throw 'verify reported ok=false' }

    Write-Host '== nrea scan: corrupt temp PCK (fail-closed evidence) =='
    $corruptDir = Join-Path $work 'corrupt-release'
    New-Item -ItemType Directory -Force -Path $corruptDir | Out-Null
    [System.IO.File]::WriteAllBytes(
        (Join-Path $corruptDir 'bad.pck'),
        [System.Text.Encoding]::ASCII.GetBytes('this is not a Godot PCK archive')
    )
    $corruptJsonRel = 'benchmarks/raw/godot-demo/scan-corrupt.json'
    $corruptJson = Join-Path $rawDir 'scan-corrupt.json'
    $scanCorrupt = Invoke-Capture -FilePath $nrea -Arguments @('scan', $corruptDir, '--json', $corruptJsonRel)
    Write-Utf8NoBom -Path (Join-Path $rawDir 'scan-corrupt.txt') -Text ((Scrub-Text $scanCorrupt.Output $work) + "`n")
    if ($scanCorrupt.ExitCode -ne 0) {
        throw "expected corrupt-only scan exit code 0, got $($scanCorrupt.ExitCode): $($scanCorrupt.Output)"
    }
    $corrupt = Get-Content $corruptJson -Raw | ConvertFrom-Json
    if ($corrupt.completeness.complete -ne $false) { throw 'corrupt PCK scan must be marked incomplete' }
    $corruptNotes = @($corrupt.completeness.notes) -join "`n"
    if ($corruptNotes -notmatch 'bad\.pck' -or $corruptNotes -notmatch 'could not be inspected') {
        throw "corrupt PCK note missing: $corruptNotes"
    }

    Write-Host '== nrea report: HTML dashboard =='
    $reportRes = Invoke-Capture -FilePath $nrea -Arguments @(
        'report',
        '--input', $baselineJsonRel,
        '--protect', $protectJsonRel,
        '--verify', $verifyJsonRel,
        '--format', 'html',
        '--output', 'benchmarks/results/godot-demo-dashboard.html'
    )
    Write-Utf8NoBom -Path (Join-Path $rawDir 'report.txt') -Text ((Scrub-Text $reportRes.Output $work) + "`n")
    if ($reportRes.ExitCode -ne 0) { throw "nrea report failed: $($reportRes.Output)" }
    if (-not (Test-Path $dashboard)) { throw 'dashboard was not written' }

    Write-Host '== summary evidence =='
    $baselineRules = Get-RuleCounts $baseline.findings
    $protectedRules = Get-RuleCounts $protected.findings
    $summary = [ordered]@{
        schema_version = '1.0'
        label = 'MEASURED'
        note = 'First-party synthetic Godot PCK fixture; no Godot runtime was used; PCK contents are reported, not rewritten.'
        generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        fixture = [ordered]@{
            path = 'fixtures/godot-demo/release/game.pck'
            format_version = 2
            engine_version = '4.3.0'
            bytes = $pckItem.Length
            sha256 = $hash1
            rebuild_idempotent = ($hash1 -eq $hash2)
            entries = 10
            self_test = [ordered]@{
                command = 'node fixtures/godot-demo/self-test.mjs'
                exit_code = $st.ExitCode
                output = $stText
                passed = ($st.ExitCode -eq 0 -and $stText -match 'PASS 15/15 checks')
            }
        }
        baseline_scan = [ordered]@{
            root_label = $baseline.root_label
            files_scanned = $baseline.files_scanned
            total_bytes = $baseline.total_bytes
            findings_total = $baseline.summary.total
            summary = $baseline.summary
            findings_by_rule = $baselineRules
            completeness = $baseline.completeness.complete
            exit_code = $scanBase.ExitCode
        }
        protect = [ordered]@{
            exit_code = $protectRes.ExitCode
            actions = @($protect.actions).Count
            before_findings = $protect.before_findings
            after_findings = $protect.after_findings
            pck_copied_byte_for_byte = ($origHash -eq $stagedHash)
            loose_exposures_removed = @('scripts/legacy_export_tool.py', 'config/dev.json', 'docs/design-notes.md')
        }
        protected_scan = [ordered]@{
            root_label = $protected.root_label
            findings_total = $protected.summary.total
            summary = $protected.summary
            findings_by_rule = $protectedRules
            completeness = $protected.completeness.complete
            exit_code = $scanProt.ExitCode
        }
        verify = [ordered]@{
            ok = $verify.ok
            files_verified = $verify.files_verified
            files_expected = $verify.files_expected
            exit_code = $verifyRes.ExitCode
        }
        corrupt_pck_fail_closed = [ordered]@{
            complete = $corrupt.completeness.complete
            notes = @($corrupt.completeness.notes)
            exit_code = $scanCorrupt.ExitCode
        }
        dashboard = 'benchmarks/results/godot-demo-dashboard.html'
    }
    $summaryPath = Join-Path $rawDir 'summary.json'
    Write-Utf8NoBom -Path $summaryPath -Text (($summary | ConvertTo-Json -Depth 10) + "`n")

    Write-Host "baseline findings: $($baseline.summary.total) (high $($baseline.summary.high), medium $($baseline.summary.medium), low $($baseline.summary.low))"
    Write-Host "protected findings: $($protected.summary.total) (high $($protected.summary.high), medium $($protected.summary.medium), low $($protected.summary.low))"
}
finally {
    if (Test-Path $work) { Remove-Item -Recurse -Force $work }
}
if (Test-Path $work) { throw 'temp work directory was not removed' }

Write-Host '== raw evidence path hygiene =='
$userPathPattern = '(?i)C:[\\/]+Users[\\/]+(?!Public\b)[A-Za-z0-9._-]+[\\/]'
$anyDrivePath = '(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/]'
$evidenceFiles = @(Get-ChildItem -Path $rawDir -File) + @(Get-Item -Path $dashboard)
$badFiles = @()
foreach ($file in $evidenceFiles) {
    $content = [System.IO.File]::ReadAllText($file.FullName)
    $scrubbed = Scrub-Text $content $work
    if ($scrubbed -ne $content) {
        Write-Utf8NoBom -Path $file.FullName -Text $scrubbed
        $content = $scrubbed
    }
    if ($content -match $userPathPattern) { $badFiles += "$($file.Name) (user path)" }
    if ($content -match $anyDrivePath) { $badFiles += "$($file.Name) (drive path)" }
    if ($content.Contains($root)) { $badFiles += "$($file.Name) (repo path)" }
    if ($content.Contains($env:USERPROFILE)) { $badFiles += "$($file.Name) (profile path)" }
    if ($content.Contains($env:TEMP)) { $badFiles += "$($file.Name) (temp path)" }
    if ($content.Contains($marker)) { $badFiles += "$($file.Name) (unredacted secret marker)" }
}
if ($badFiles.Count -gt 0) {
    throw "evidence failed path/secret hygiene: $($badFiles -join ', ')"
}
Write-Host "no absolute/temp/repo paths or unredacted markers in evidence ($($evidenceFiles.Count) files)"
Write-Host '== godot e2e done =='
