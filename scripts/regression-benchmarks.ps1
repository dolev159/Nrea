# Reproducible functional / performance / memory regression benchmark suite for NREA.
#
# Measures existing first-party fixtures before/after NREA protection (nrea protect)
# and hardening (nrea harden js-terser / js-obfuscator), plus fixture-provided
# hardened/stripped variants where present. No paid LLM calls, no network services.
#
# For every scenario/variant:
#   - copies/stages into a unique temp directory (never modifies repo fixtures)
#   - runs the fixture functional self-test once (raw functional-<variant>.txt)
#   - runs `nrea scan` (raw scan-<variant>.json; findings before/after)
#   - runs `nrea protect` / `nrea harden` and `nrea verify` / `nrea compare` where meaningful
#   - runs `nrea benchmark --command ... --runs N` (raw benchmark-<variant>.json;
#     wall-clock ms and peak working set labelled MEASURED / NOT MEASURED)
#   - writes raw evidence under benchmarks/raw/regression-benchmarks/<scenario>/
#   - writes benchmarks/raw/regression-benchmarks/summary.json
#   - renders benchmarks/results/regression-benchmarks-dashboard.html via `nrea report`
#     (representative scenario) plus an appended multi-scenario summary table
#   - scrubs and asserts no drive/user/temp/repo paths or secret-like values remain
#
# Exit codes: 0 = all executed scenarios passed functional checks (skips allowed);
#             1 = a functional/verification/benchmark check failed or cleanup/hygiene failed;
#             2 = usage error.
#
# Usage (from repo root):
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts/regression-benchmarks.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts/regression-benchmarks.ps1 -Runs 5 -SkipBuild
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts/regression-benchmarks.ps1 -Scenario js-small,wasm
[CmdletBinding()]
param(
    [int]$Runs = 10,
    [switch]$SkipBuild,
    [string[]]$Scenario = @()
)

$ErrorActionPreference = 'Stop'

$script:Root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
Set-Location -LiteralPath $script:Root

$rawRoot = Join-Path $script:Root 'benchmarks\raw\regression-benchmarks'
$resultsDir = Join-Path $script:Root 'benchmarks\results'
$dashboard = Join-Path $resultsDir 'regression-benchmarks-dashboard.html'
$nrea = Join-Path $script:Root 'target\release\nrea.exe'
$script:WorkDir = $null
$script:Runs = $Runs

if ($Runs -lt 1 -or $Runs -gt 50) {
    [Console]::Error.WriteLine('Runs must be between 1 and 50 (nrea benchmark clamps runs to 1..50).')
    exit 2
}

$allScenarioNames = @('js-small', 'js-large', 'wasm', 'dotnet', 'native-audit', 'python')
$selected = @($allScenarioNames)
if ($Scenario -and $Scenario.Count -gt 0) {
    $requested = @()
    foreach ($s in $Scenario) {
        foreach ($part in ([string]$s -split ',')) {
            $t = $part.Trim()
            if ($t) { $requested += $t.ToLowerInvariant() }
        }
    }
    $unknown = @($requested | Where-Object { $allScenarioNames -notcontains $_ })
    if ($unknown.Count -gt 0) {
        [Console]::Error.WriteLine("unknown scenario(s): " + ($unknown -join ', ') + '; available: ' + ($allScenarioNames -join ', '))
        exit 2
    }
    $selected = @($allScenarioNames | Where-Object { $requested -contains $_ })
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Read-Utf8 {
    param([string]$Path)
    return [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
}

function ConvertTo-ProcessArgument {
    param([string]$Value)
    if ($null -eq $Value -or $Value.Length -eq 0) { return '""' }
    if ($Value -notmatch '[\s"]') { return $Value }
    $bs = [char]92
    $quote = [char]34
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append($quote)
    $backslashes = 0
    for ($i = 0; $i -lt $Value.Length; $i++) {
        $ch = $Value[$i]
        if ($ch -eq $bs) {
            $backslashes += 1
        } elseif ($ch -eq $quote) {
            if ($backslashes -gt 0) {
                [void]$sb.Append($bs, ($backslashes * 2 + 1))
            } else {
                [void]$sb.Append($bs)
            }
            [void]$sb.Append($quote)
            $backslashes = 0
        } else {
            if ($backslashes -gt 0) {
                [void]$sb.Append($bs, $backslashes)
                $backslashes = 0
            }
            [void]$sb.Append($ch)
        }
    }
    if ($backslashes -gt 0) {
        [void]$sb.Append($bs, ($backslashes * 2))
    }
    [void]$sb.Append($quote)
    return $sb.ToString()
}

function Invoke-Capture {
    param(
        [string]$FilePath,
        [string[]]$Arguments = @(),
        [string]$WorkingDirectory = $script:Root
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $quoted = @()
    foreach ($a in $Arguments) { $quoted += (ConvertTo-ProcessArgument ([string]$a)) }
    $psi.Arguments = ($quoted -join ' ')
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    try {
        [void]$proc.Start()
    } catch {
        $msg = $_.Exception.Message
        return [pscustomobject]@{ ExitCode = 127; StdOut = ''; StdErr = $msg; Output = $msg }
    }
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $stdout = ''
    $stderr = ''
    try { $stdout = [string]$outTask.Result } catch { $stdout = '' }
    try { $stderr = [string]$errTask.Result } catch { $stderr = '' }
    $code = $proc.ExitCode
    $proc.Dispose()
    $lines = @()
    if ($stdout) { $lines += @(($stdout -split "`r?`n") | Where-Object { $_ -ne '' }) }
    if ($stderr) { $lines += @(($stderr -split "`r?`n") | Where-Object { $_ -ne '' }) }
    return [pscustomobject]@{
        ExitCode = $code
        StdOut = $stdout.Trim()
        StdErr = $stderr.Trim()
        Output = (($lines -join "`n").Trim())
    }
}

function Limit-Text {
    param([string]$Text, [int]$Max = 400)
    if ($null -eq $Text) { return '' }
    $t = ($Text -replace "`r?`n", ' ').Trim()
    if ($t.Length -gt $Max) { return $t.Substring(0, $Max) + '...' }
    return $t
}

function Scrub-Text {
    param([string]$Text)
    if ($null -eq $Text) { return $Text }
    $variants = @($script:Root, $script:WorkDir, $env:USERPROFILE, $env:TEMP, [System.IO.Path]::GetTempPath())
    $variants = @($variants | Where-Object { $_ -and $_.Length -gt 1 } | Sort-Object -Property Length -Descending -Unique)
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
    # Generic absolute Windows drive paths (raw and JSON-escaped).
    $Text = [regex]::Replace($Text, '[A-Za-z]:\\+[^\s"''<>]+', '<path>')
    $Text = [regex]::Replace($Text, '[A-Za-z]:/+[^\s"''<>]+', '<path>')
    return $Text
}

function Assert-Hygiene {
    param([string]$Path, [string]$Label)
    $text = Read-Utf8 $Path
    foreach ($needle in @($script:Root, $script:WorkDir, $env:USERPROFILE, $env:TEMP)) {
        if ($needle -and $text.IndexOf($needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            throw "absolute path leaked in $Label"
        }
    }
    if ($text -match '(?<![A-Za-z0-9_])[A-Za-z]:[\\/]') { throw "drive path leaked in $Label" }
    if ($text -match '(?i)C:[\\/]+Users[\\/]') { throw "user path leaked in $Label" }
    $placeholderMarker = 'DEMO_ONLY_NOT_A_REAL_' + 'SECRET'
    if ($text.Contains($placeholderMarker)) { throw "secret-like value leaked in $Label" }
    foreach ($pat in @(
        '-----BEGIN [A-Z ]*PRIVATE KEY-----',
        '\bfw_[A-Za-z0-9]{16,}',
        '\bghp_[A-Za-z0-9]{30,}'
    )) {
        if ([regex]::IsMatch($text, $pat)) { throw "secret-like value leaked in $Label" }
    }
}

function Invoke-Nrea {
    param([string[]]$Arguments, [int[]]$AllowedExitCodes = @(0))
    $res = Invoke-Capture -FilePath $nrea -Arguments $Arguments -WorkingDirectory $script:Root
    if ($AllowedExitCodes -notcontains $res.ExitCode) {
        $shown = @()
        foreach ($a in $Arguments) {
            if ($a.Length -gt 120) { $shown += ($a.Substring(0, 120) + '...') } else { $shown += $a }
        }
        throw ("nrea {0} failed with exit code {1}: {2}" -f ($shown -join ' '), $res.ExitCode, (Limit-Text $res.Output 400))
    }
    return $res
}

function ConvertTo-BenchmarkCommand {
    param([string[]]$Argv)
    $parts = @()
    foreach ($a in $Argv) {
        if ($a -match '[\s"]') { $parts += ('"' + ($a -replace '"', '\"') + '"') } else { $parts += $a }
    }
    return ($parts -join ' ')
}

function Get-CheckResult {
    param([string]$Kind, [string]$Output, [int]$Expected)
    $checks = $null
    $passed = $false
    if ($null -eq $Output) { $Output = '' }
    switch ($Kind) {
        'js' {
            if ($Output -match 'SELF-TEST PASS checks=(\d+)') {
                $checks = [int]$Matches[1]
                $passed = ($checks -eq $Expected)
            }
        }
        'dotnet' {
            if ($Output -match 'self-test: PASS \((\d+) checks\)') {
                $checks = [int]$Matches[1]
                $passed = ($checks -eq $Expected)
            }
        }
        'native' {
            if ($Output -match 'PASS (\d+)/(\d+) checks') {
                $n = [int]$Matches[1]
                $d = [int]$Matches[2]
                $checks = $n
                $passed = ($n -eq $Expected -and $d -eq $Expected)
            }
        }
        'python' {
            if ($Output -match 'self-test: (\d+)/(\d+) checks passed') {
                $n = [int]$Matches[1]
                $d = [int]$Matches[2]
                $checks = $n
                $passed = ($n -eq $Expected -and $d -eq $Expected)
            }
        }
    }
    return @{ Checks = $checks; Passed = $passed }
}

function Get-ScanData {
    param([string]$Path)
    $j = (Read-Utf8 $Path) | ConvertFrom-Json
    $sev = [ordered]@{ critical = 0; high = 0; medium = 0; low = 0; info = 0 }
    if ($null -ne $j.summary) {
        foreach ($k in @('critical', 'high', 'medium', 'low', 'info')) {
            $prop = $j.summary.PSObject.Properties[$k]
            if ($null -ne $prop -and $null -ne $prop.Value) { $sev[$k] = [int]$prop.Value }
        }
    }
    $byRule = [ordered]@{}
    foreach ($f in @($j.findings)) {
        if ($null -eq $f) { continue }
        $rid = [string]$f.rule_id
        if ($byRule.Contains($rid)) { $byRule[$rid] = [int]$byRule[$rid] + 1 }
        else { $byRule[$rid] = 1 }
    }
    $total = @($j.findings).Count
    if ($null -ne $j.summary) {
        $tp = $j.summary.PSObject.Properties['total']
        if ($null -ne $tp -and $null -ne $tp.Value) { $total = [int]$tp.Value }
    }
    return [ordered]@{
        files_scanned = [int]$j.files_scanned
        total_bytes = [int64]$j.total_bytes
        findings_total = $total
        findings_by_severity = $sev
        findings_by_rule = $byRule
    }
}

function New-EmptyFunctional {
    param([int]$ExpectedChecks)
    return [ordered]@{
        measurement = 'NOT MEASURED'
        reason = $null
        self_test_exit_code = $null
        self_test_checks = $null
        expected_checks = $ExpectedChecks
        self_test_passed = $null
        runs = $null
        passed_runs = $null
        failed_runs = $null
        raw_run_ms = @()
        min_ms = $null
        median_ms = $null
        max_ms = $null
    }
}

function New-FailedVariantResult {
    param(
        [string]$Name,
        [string]$Role,
        [string]$Message,
        [string]$Adapter = '',
        [string]$Profile = '',
        [bool]$VerifyRequired = $false,
        [int]$ExpectedChecks = 0
    )
    $adapterVal = $null
    if ($Adapter) { $adapterVal = $Adapter }
    $profileVal = $null
    if ($Profile) { $profileVal = $Profile }
    return [ordered]@{
        name = $Name
        role = $Role
        status = 'FAIL'
        adapter = $adapterVal
        profile = $profileVal
        command_display = ''
        artifact_files = $null
        artifact_bytes = $null
        functional = (New-EmptyFunctional -ExpectedChecks $ExpectedChecks)
        memory_peak_kb = $null
        memory_measurement = 'NOT MEASURED'
        scan = $null
        verify = [ordered]@{ required = $VerifyRequired; exit_code = $null; ok = $null }
        compare = $null
        protect = $null
        harden = $null
        evidence = [ordered]@{}
        failures = @($Message)
    }
}

function New-ProtectedVariantDir {
    param([string]$RawDir, [string]$SourceDir, [string]$OutDir)
    $protectJson = Join-Path $RawDir 'protect.json'
    $res = Invoke-Nrea -Arguments @('protect', $SourceDir, '--output', $OutDir, '--json', $protectJson) -AllowedExitCodes @(0, 1)
    if (-not (Test-Path -LiteralPath $OutDir)) {
        throw "nrea protect did not create output directory (exit $($res.ExitCode))"
    }
    if (-not (Test-Path -LiteralPath $protectJson)) {
        throw 'nrea protect did not write protect.json'
    }
    $p = (Read-Utf8 $protectJson) | ConvertFrom-Json
    $before = 0
    $after = 0
    if ($null -ne $p.before_findings) { $before = [int]$p.before_findings.total }
    if ($null -ne $p.after_findings) { $after = [int]$p.after_findings.total }
    return [ordered]@{
        exit_code = [int]$res.ExitCode
        files_copied = [int]$p.files_copied
        files_removed = [int]$p.files_removed
        files_archived = [int]$p.files_archived
        bytes_copied = [int64]$p.bytes_copied
        before_findings_total = $before
        after_findings_total = $after
    }
}

function New-HardenedVariantDir {
    param([string]$RawDir, [string]$SourceDir, [string]$OutDir, [string]$Adapter, [string]$VariantName)
    $hardenJson = Join-Path $RawDir ("harden-$VariantName.json")
    $res = Invoke-Nrea -Arguments @(
        'harden', $SourceDir, '--output', $OutDir, '--adapter', $Adapter,
        '--target', 'app.js', '--tool-dir', 'tools\js-hardening', '--json', $hardenJson
    ) -AllowedExitCodes @(0, 1)
    if (-not (Test-Path -LiteralPath $OutDir)) {
        throw "nrea harden ($Adapter) did not create output directory (exit $($res.ExitCode))"
    }
    if (-not (Test-Path -LiteralPath $hardenJson)) {
        throw "nrea harden ($Adapter) did not write harden-$VariantName.json"
    }
    $h = (Read-Utf8 $hardenJson) | ConvertFrom-Json
    return [ordered]@{
        exit_code = [int]$res.ExitCode
        adapter = [string]$h.adapter
        adapter_version = [string]$h.adapter_version
        artifact_bytes_before = [int64]$h.artifact_bytes_before
        artifact_bytes_after = [int64]$h.artifact_bytes_after
        manifest_written = [bool]$h.manifest_written
    }
}

function Invoke-Variant {
    param(
        [string]$Scenario,
        [string]$RawDir,
        [string]$Name,
        [string]$Role,
        [string]$ArtifactDir,
        [string]$CheckKind,
        [int]$ExpectedChecks,
        [string[]]$CommandArgv = $null,
        [string]$DisplayCommand = '',
        [bool]$VerifyRequired = $false,
        [string]$CompareBase = '',
        [string]$FunctionalNote = '',
        [string]$Adapter = '',
        [string]$Profile = '',
        $ProtectMeta = $null,
        $HardenMeta = $null
    )
    $failures = New-Object System.Collections.ArrayList
    $evidence = [ordered]@{}
    $functional = New-EmptyFunctional -ExpectedChecks $ExpectedChecks
    $scanData = $null
    $scanExit = $null
    $artifactFiles = $null
    $artifactBytes = $null
    $memoryPeakKb = $null
    $memoryMeasurement = 'NOT MEASURED'
    $verifyObj = [ordered]@{ required = $VerifyRequired; exit_code = $null; ok = $null }
    $compareObj = $null
    $adapterVal = $null
    if ($Adapter) { $adapterVal = $Adapter }
    $profileVal = $null
    if ($Profile) { $profileVal = $Profile }

    # --- scan ---
    $scanPath = Join-Path $RawDir ("scan-$Name.json")
    try {
        $scanRes = Invoke-Nrea -Arguments @('scan', $ArtifactDir, '--json', $scanPath) -AllowedExitCodes @(0, 1)
        $scanExit = [int]$scanRes.ExitCode
        if (-not (Test-Path -LiteralPath $scanPath)) { throw 'scan JSON was not written' }
        $scanData = Get-ScanData -Path $scanPath
        $evidence.scan = "scan-$Name.json"
    } catch {
        [void]$failures.Add('scan failed: ' + (Scrub-Text (Limit-Text $_.Exception.Message 300)))
        $scanData = [ordered]@{
            files_scanned = $null
            total_bytes = $null
            findings_total = $null
            findings_by_severity = [ordered]@{ critical = $null; high = $null; medium = $null; low = $null; info = $null }
            findings_by_rule = [ordered]@{}
        }
    }

    # --- functional self-test + benchmark ---
    $benchPath = Join-Path $RawDir ("benchmark-$Name.json")
    $hasCommand = ($null -ne $CommandArgv -and $CommandArgv.Count -gt 0)
    if ($hasCommand) {
        $st = Invoke-Capture -FilePath $CommandArgv[0] -Arguments @($CommandArgv | Select-Object -Skip 1) -WorkingDirectory $script:Root
        $outText = $st.Output
        if ($outText.Length -gt 0 -and -not $outText.EndsWith("`n")) { $outText += "`n" }
        Write-Utf8NoBom -Path (Join-Path $RawDir ("functional-$Name.txt")) -Text (Scrub-Text $outText)
        $evidence.functional = "functional-$Name.txt"
        $parsed = Get-CheckResult -Kind $CheckKind -Output $st.Output -Expected $ExpectedChecks
        $functional.measurement = 'MEASURED'
        $functional.self_test_exit_code = [int]$st.ExitCode
        $functional.self_test_checks = $parsed.Checks
        $functional.self_test_passed = [bool]($st.ExitCode -eq 0 -and $parsed.Passed)
        if (-not $functional.self_test_passed) {
            [void]$failures.Add("self-test failed: exit=$($st.ExitCode) checks=$($parsed.Checks)/$ExpectedChecks")
        }
        try {
            $cmdStr = ConvertTo-BenchmarkCommand -Argv $CommandArgv
            $benchRes = Invoke-Nrea -Arguments @(
                'benchmark', $ArtifactDir, '--command', $cmdStr, '--runs', "$script:Runs", '--json', $benchPath
            ) -AllowedExitCodes @(0, 1)
            if (-not (Test-Path -LiteralPath $benchPath)) { throw 'benchmark JSON was not written' }
            $evidence.benchmark = "benchmark-$Name.json"
            $b = (Read-Utf8 $benchPath) | ConvertFrom-Json
            $artifactFiles = [int]$b.artifact_files
            $artifactBytes = [int64]$b.artifact_bytes
            if ($null -eq $b.functional) {
                [void]$failures.Add('benchmark JSON has no functional result although a command was provided')
            } else {
                $bf = $b.functional
                $functional.runs = [int]$bf.runs
                $functional.passed_runs = [int]$bf.passed
                $functional.failed_runs = [int]$bf.failed
                $functional.raw_run_ms = @($bf.raw_run_ms | ForEach-Object { [int64]$_ })
                $functional.min_ms = [int64]$bf.min_ms
                $functional.median_ms = [int64]$bf.median_ms
                $functional.max_ms = [int64]$bf.max_ms
                if ([int]$bf.passed -ne $script:Runs -or [int]$bf.failed -ne 0) {
                    [void]$failures.Add("benchmark functional runs failed: passed=$($bf.passed)/$($bf.runs) failed=$($bf.failed)")
                }
                if ([int]$benchRes.ExitCode -ne 0 -and [int]$bf.failed -eq 0) {
                    [void]$failures.Add("nrea benchmark exited with code $($benchRes.ExitCode) despite zero failed runs")
                }
            }
            if ($null -ne $b.memory_peak_kb) {
                $memoryPeakKb = [int64]$b.memory_peak_kb
                $memoryMeasurement = [string]$b.memory_measurement
            } else {
                $memoryPeakKb = $null
                $memoryMeasurement = 'NOT MEASURED'
            }
        } catch {
            [void]$failures.Add('benchmark failed: ' + (Scrub-Text (Limit-Text $_.Exception.Message 300)))
        }
    } else {
        $noteText = 'NOT MEASURED: ' + $FunctionalNote + "`n"
        Write-Utf8NoBom -Path (Join-Path $RawDir ("functional-$Name.txt")) -Text $noteText
        $evidence.functional = "functional-$Name.txt"
        $functional.measurement = 'NOT MEASURED'
        $functional.reason = $FunctionalNote
        try {
            $benchRes = Invoke-Nrea -Arguments @(
                'benchmark', $ArtifactDir, '--runs', "$script:Runs", '--json', $benchPath
            ) -AllowedExitCodes @(0, 1)
            if (-not (Test-Path -LiteralPath $benchPath)) { throw 'benchmark JSON was not written' }
            $evidence.benchmark = "benchmark-$Name.json"
            $b = (Read-Utf8 $benchPath) | ConvertFrom-Json
            $artifactFiles = [int]$b.artifact_files
            $artifactBytes = [int64]$b.artifact_bytes
            if ($null -ne $b.memory_peak_kb) {
                $memoryPeakKb = [int64]$b.memory_peak_kb
                $memoryMeasurement = [string]$b.memory_measurement
            } else {
                $memoryPeakKb = $null
                $memoryMeasurement = 'NOT MEASURED'
            }
        } catch {
            [void]$failures.Add('benchmark failed: ' + (Scrub-Text (Limit-Text $_.Exception.Message 300)))
        }
    }

    if ($null -eq $artifactFiles -and $null -ne $scanData -and $null -ne $scanData.files_scanned) {
        $artifactFiles = [int]$scanData.files_scanned
        $artifactBytes = [int64]$scanData.total_bytes
    }

    # --- verify (protected / hardened variants with a manifest) ---
    if ($VerifyRequired) {
        $verifyPath = Join-Path $RawDir ("verify-$Name.json")
        try {
            $vr = Invoke-Nrea -Arguments @('verify', $ArtifactDir, '--json', $verifyPath) -AllowedExitCodes @(0)
            $verifyObj.exit_code = [int]$vr.ExitCode
            if (-not (Test-Path -LiteralPath $verifyPath)) { throw 'verify JSON was not written' }
            $v = (Read-Utf8 $verifyPath) | ConvertFrom-Json
            $verifyObj.ok = [bool]$v.ok
            $evidence.verify = "verify-$Name.json"
            if (-not $verifyObj.ok) { [void]$failures.Add('nrea verify returned ok=false') }
        } catch {
            $verifyObj.ok = $false
            [void]$failures.Add('verify failed: ' + (Scrub-Text (Limit-Text $_.Exception.Message 300)))
        }
    }

    # --- compare (non-baseline variants against the reference source) ---
    if ($CompareBase) {
        $comparePath = Join-Path $RawDir ("compare-$Name.json")
        try {
            $cr = Invoke-Nrea -Arguments @('compare', $CompareBase, $ArtifactDir, '--json', $comparePath) -AllowedExitCodes @(0)
            if (-not (Test-Path -LiteralPath $comparePath)) { throw 'compare JSON was not written' }
            $c = (Read-Utf8 $comparePath) | ConvertFrom-Json
            $compareObj = [ordered]@{
                exit_code = [int]$cr.ExitCode
                left_bytes = [int64]$c.left_bytes
                right_bytes = [int64]$c.right_bytes
                bytes_delta = [int64]$c.bytes_delta
                findings_resolved = [int]$c.findings_resolved
                findings_remaining = [int]$c.findings_remaining
            }
            $evidence.compare = "compare-$Name.json"
        } catch {
            [void]$failures.Add('compare failed: ' + (Scrub-Text (Limit-Text $_.Exception.Message 300)))
        }
    }

    $scanObj = [ordered]@{
        exit_code = $scanExit
        files_scanned = $scanData.files_scanned
        total_bytes = $scanData.total_bytes
        findings_total = $scanData.findings_total
        findings_by_severity = $scanData.findings_by_severity
        findings_by_rule = $scanData.findings_by_rule
    }

    return [ordered]@{
        name = $Name
        role = $Role
        status = $(if ($failures.Count -eq 0) { 'PASS' } else { 'FAIL' })
        adapter = $adapterVal
        profile = $profileVal
        command_display = $DisplayCommand
        artifact_files = $artifactFiles
        artifact_bytes = $artifactBytes
        functional = $functional
        memory_peak_kb = $memoryPeakKb
        memory_measurement = $memoryMeasurement
        scan = $scanObj
        verify = $verifyObj
        compare = $compareObj
        protect = $ProtectMeta
        harden = $HardenMeta
        evidence = $evidence
        failures = @($failures)
    }
}

function Add-VariantOutcome {
    param(
        [System.Collections.ArrayList]$VariantResults,
        [System.Collections.ArrayList]$ScenarioFailures,
        [string]$RawDir,
        $Spec
    )
    $specName = [string]$Spec.Name
    try {
        $res = Invoke-Variant @Spec
        [void]$VariantResults.Add($res)
        if ($res.status -ne 'PASS') {
            foreach ($f in @($res.failures)) { [void]$ScenarioFailures.Add("$specName`: $f") }
        }
    } catch {
        $msg = Scrub-Text (Limit-Text $_.Exception.Message 400)
        Add-FailedVariantOutcome -VariantResults $VariantResults -ScenarioFailures $ScenarioFailures -RawDir $RawDir `
            -Name $specName -Role ([string]$Spec.Role) -Message $msg -Adapter ([string]$Spec.Adapter) `
            -Profile ([string]$Spec.Profile) -VerifyRequired ([bool]$Spec.VerifyRequired) -ExpectedChecks ([int]$Spec.ExpectedChecks)
    }
}

function Add-FailedVariantOutcome {
    param(
        [System.Collections.ArrayList]$VariantResults,
        [System.Collections.ArrayList]$ScenarioFailures,
        [string]$RawDir,
        [string]$Name,
        [string]$Role,
        [string]$Message,
        [string]$Adapter = '',
        [string]$Profile = '',
        [bool]$VerifyRequired = $false,
        [int]$ExpectedChecks = 0
    )
    $msg = Scrub-Text (Limit-Text $Message 400)
    [void]$ScenarioFailures.Add("$Name`: $msg")
    Write-Utf8NoBom -Path (Join-Path $RawDir ("error-$Name.txt")) -Text ("variant failed: $msg`n")
    $failed = New-FailedVariantResult -Name $Name -Role $Role -Message $msg -Adapter $Adapter -Profile $Profile -VerifyRequired $VerifyRequired -ExpectedChecks $ExpectedChecks
    [void]$VariantResults.Add($failed)
}

function Remove-WorkDirectory {
    if (-not $script:WorkDir) { return $true }
    if (-not (Test-Path -LiteralPath $script:WorkDir)) { return $true }
    for ($i = 0; $i -lt 5; $i++) {
        try {
            Remove-Item -LiteralPath $script:WorkDir -Recurse -Force -ErrorAction Stop
        } catch {
            Start-Sleep -Milliseconds 300
        }
        if (-not (Test-Path -LiteralPath $script:WorkDir)) { return $true }
    }
    return (-not (Test-Path -LiteralPath $script:WorkDir))
}

function ConvertTo-HtmlText {
    param([string]$Value)
    if ($null -eq $Value) { return '' }
    $s = [string]$Value
    $s = $s.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace('"', '&quot;')
    return $s
}

# ---------------------------------------------------------------------------
# Build release nrea if missing or older than Cargo sources (with retry).
# ---------------------------------------------------------------------------
$needBuild = -not (Test-Path -LiteralPath $nrea)
if (-not $needBuild) {
    $exeTime = (Get-Item -LiteralPath $nrea).LastWriteTimeUtc
    $sourceItems = @()
    $cratesDir = Join-Path $script:Root 'crates'
    if (Test-Path -LiteralPath $cratesDir) {
        $sourceItems += @(Get-ChildItem -LiteralPath $cratesDir -Recurse -Filter '*.rs' -File)
    }
    foreach ($rel in @('Cargo.toml', 'Cargo.lock')) {
        $p = Join-Path $script:Root $rel
        if (Test-Path -LiteralPath $p) { $sourceItems += @(Get-Item -LiteralPath $p) }
    }
    foreach ($s in $sourceItems) {
        if ($s.LastWriteTimeUtc -gt $exeTime) { $needBuild = $true; break }
    }
}
$buildMode = 'existing'
if ($needBuild) {
    if ($SkipBuild) {
        if (-not (Test-Path -LiteralPath $nrea)) {
            [Console]::Error.WriteLine('target/release/nrea.exe is missing and -SkipBuild was specified.')
            exit 2
        }
        $buildMode = 'existing (stale; -SkipBuild)'
        Write-Host '== -SkipBuild: using existing target\release\nrea.exe even though sources are newer =='
    } else {
        Write-Host '== building nrea (release) =='
        $built = $false
        for ($attempt = 1; $attempt -le 6; $attempt++) {
            $prev = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            & cargo build --release -p nrea-cli 2>&1 | ForEach-Object { Write-Host "$_" }
            $buildCode = $LASTEXITCODE
            $ErrorActionPreference = $prev
            if ($buildCode -eq 0 -and (Test-Path -LiteralPath $nrea)) { $built = $true; break }
            Write-Host "cargo build attempt $attempt failed (exit $buildCode); retrying in 5s..."
            Start-Sleep -Seconds 5
        }
        if (-not $built) { throw 'cargo build --release -p nrea-cli failed after retries' }
        $buildMode = 'built'
    }
}
if (-not (Test-Path -LiteralPath $nrea)) { throw 'release nrea binary missing after build check' }

$hasNode = [bool](Get-Command node -ErrorAction SilentlyContinue)
$hasPython = [bool](Get-Command python -ErrorAction SilentlyContinue)
$hasDotnet = [bool](Get-Command dotnet -ErrorAction SilentlyContinue)
$jsToolsDir = Join-Path $script:Root 'tools\js-hardening'
$hasTerser = Test-Path -LiteralPath (Join-Path $jsToolsDir 'node_modules\terser\package.json')
$hasObfuscator = Test-Path -LiteralPath (Join-Path $jsToolsDir 'node_modules\javascript-obfuscator\package.json')
$script:UsedTools = [ordered]@{
    node = $false
    python = $false
    dotnet = $false
    terser = $false
    javascript_obfuscator = $false
}

if (Test-Path -LiteralPath $rawRoot) { Remove-Item -LiteralPath $rawRoot -Recurse -Force }
New-Item -ItemType Directory -Force -Path $rawRoot, $resultsDir | Out-Null

$script:WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ('nrea-regression-bench-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $script:WorkDir | Out-Null

$scenarioResults = New-Object System.Collections.ArrayList
$cleanupFailures = New-Object System.Collections.ArrayList

try {
    foreach ($scenarioName in $selected) {
        Write-Host "== scenario: $scenarioName =="
        $rawDir = Join-Path $rawRoot $scenarioName
        New-Item -ItemType Directory -Force -Path $rawDir | Out-Null
        $variantResults = New-Object System.Collections.ArrayList
        $skippedVariants = New-Object System.Collections.ArrayList
        $scenarioFailures = New-Object System.Collections.ArrayList
        $commands = New-Object System.Collections.ArrayList

        $scenarioObj = [ordered]@{
            name = $scenarioName
            fixture = ''
            reference_variant = ''
            status = 'PASS'
            skip_reason = $null
            expected_checks = $null
            findings_before_total = $null
            variants = @()
            skipped_variants = @()
            failure_messages = @()
            notes = @()
        }
        $skipReason = $null

        switch ($scenarioName) {
            'js-small' {
                $fixtureRel = 'fixtures/js-protect-demo'
                $releaseDir = Join-Path $script:Root ($fixtureRel -replace '/', '\')
                $releaseDir = Join-Path $releaseDir 'release'
                $testJs = Join-Path (Join-Path $script:Root ($fixtureRel -replace '/', '\')) 'test.js'
                $scenarioObj.fixture = 'fixtures/js-protect-demo/release'
                $scenarioObj.reference_variant = 'baseline'
                $scenarioObj.expected_checks = 11
                if (-not (Test-Path -LiteralPath $releaseDir) -or -not (Test-Path -LiteralPath $testJs)) {
                    $skipReason = 'fixtures/js-protect-demo fixture files missing'
                } elseif (-not $hasNode) {
                    $skipReason = 'node not found on PATH'
                } else {
                    $script:UsedTools.node = $true
                    [void]$commands.Add('nrea scan fixtures/js-protect-demo/release --json scan-baseline.json')
                    [void]$commands.Add('node fixtures/js-protect-demo/test.js fixtures/js-protect-demo/release/app.js')
                    [void]$commands.Add("nrea benchmark fixtures/js-protect-demo/release --command `"node fixtures/js-protect-demo/test.js <artifact>/app.js`" --runs $Runs --json benchmark-baseline.json")

                    Add-VariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        Scenario = $scenarioName; RawDir = $rawDir; Name = 'baseline'; Role = 'baseline'
                        ArtifactDir = $releaseDir; CheckKind = 'js'; ExpectedChecks = 11
                        CommandArgv = @('node', $testJs, (Join-Path $releaseDir 'app.js'))
                        DisplayCommand = 'node fixtures/js-protect-demo/test.js <artifact>/app.js'
                        VerifyRequired = $false; CompareBase = ''; FunctionalNote = ''; Adapter = ''; Profile = ''
                        ProtectMeta = $null; HardenMeta = $null
                    }

                    # protected
                    $protDir = Join-Path $script:WorkDir 'js-small-protected'
                    $protMeta = $null
                    try {
                        $protMeta = New-ProtectedVariantDir -RawDir $rawDir -SourceDir $releaseDir -OutDir $protDir
                        [void]$commands.Add('nrea protect fixtures/js-protect-demo/release --output <WORK>/js-small-protected --json protect.json')
                        [void]$commands.Add('nrea verify <WORK>/js-small-protected --json verify-protected.json')
                        [void]$commands.Add('nrea compare fixtures/js-protect-demo/release <WORK>/js-small-protected --json compare-protected.json')
                    } catch {
                        Add-FailedVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir `
                            -Name 'protected' -Role 'protected' -Message $_.Exception.Message -VerifyRequired $true -ExpectedChecks 11
                    }
                    if ($null -ne $protMeta) {
                        Add-VariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                            Scenario = $scenarioName; RawDir = $rawDir; Name = 'protected'; Role = 'protected'
                            ArtifactDir = $protDir; CheckKind = 'js'; ExpectedChecks = 11
                            CommandArgv = @('node', $testJs, (Join-Path $protDir 'app.js'))
                            DisplayCommand = 'node fixtures/js-protect-demo/test.js <artifact>/app.js'
                            VerifyRequired = $true; CompareBase = $releaseDir; FunctionalNote = ''; Adapter = ''; Profile = ''
                            ProtectMeta = $protMeta; HardenMeta = $null
                        }
                    }

                    # terser
                    if (-not $hasTerser) {
                        [void]$skippedVariants.Add([ordered]@{ name = 'terser'; reason = 'tools/js-hardening/node_modules/terser missing (run npm ci in tools/js-hardening)' })
                    } else {
                        $script:UsedTools.terser = $true
                        $terserDir = Join-Path $script:WorkDir 'js-small-terser'
                        $terserMeta = $null
                        try {
                            $terserMeta = New-HardenedVariantDir -RawDir $rawDir -SourceDir $releaseDir -OutDir $terserDir -Adapter 'js-terser' -VariantName 'terser'
                            [void]$commands.Add('nrea harden fixtures/js-protect-demo/release --output <WORK>/js-small-terser --adapter js-terser --target app.js --tool-dir tools/js-hardening --json harden-terser.json')
                            [void]$commands.Add('nrea verify <WORK>/js-small-terser --json verify-terser.json')
                            [void]$commands.Add('nrea compare fixtures/js-protect-demo/release <WORK>/js-small-terser --json compare-terser.json')
                        } catch {
                            Add-FailedVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir `
                                -Name 'terser' -Role 'hardened' -Message $_.Exception.Message -Adapter 'js-terser' -VerifyRequired $true -ExpectedChecks 11
                        }
                        if ($null -ne $terserMeta) {
                            Add-VariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                                Scenario = $scenarioName; RawDir = $rawDir; Name = 'terser'; Role = 'hardened'
                                ArtifactDir = $terserDir; CheckKind = 'js'; ExpectedChecks = 11
                                CommandArgv = @('node', $testJs, (Join-Path $terserDir 'app.js'))
                                DisplayCommand = 'node fixtures/js-protect-demo/test.js <artifact>/app.js'
                                VerifyRequired = $true; CompareBase = $releaseDir; FunctionalNote = ''; Adapter = 'js-terser'; Profile = ''
                                ProtectMeta = $null; HardenMeta = $terserMeta
                            }
                        }
                    }

                    # obfuscated
                    if (-not $hasObfuscator) {
                        [void]$skippedVariants.Add([ordered]@{ name = 'obfuscated'; reason = 'tools/js-hardening/node_modules/javascript-obfuscator missing (run npm ci in tools/js-hardening)' })
                    } else {
                        $script:UsedTools.javascript_obfuscator = $true
                        $obfDir = Join-Path $script:WorkDir 'js-small-obfuscated'
                        $obfMeta = $null
                        try {
                            $obfMeta = New-HardenedVariantDir -RawDir $rawDir -SourceDir $releaseDir -OutDir $obfDir -Adapter 'js-obfuscator' -VariantName 'obfuscated'
                            [void]$commands.Add('nrea harden fixtures/js-protect-demo/release --output <WORK>/js-small-obfuscated --adapter js-obfuscator --target app.js --tool-dir tools/js-hardening --json harden-obfuscated.json')
                            [void]$commands.Add('nrea verify <WORK>/js-small-obfuscated --json verify-obfuscated.json')
                            [void]$commands.Add('nrea compare fixtures/js-protect-demo/release <WORK>/js-small-obfuscated --json compare-obfuscated.json')
                        } catch {
                            Add-FailedVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir `
                                -Name 'obfuscated' -Role 'hardened' -Message $_.Exception.Message -Adapter 'js-obfuscator' -VerifyRequired $true -ExpectedChecks 11
                        }
                        if ($null -ne $obfMeta) {
                            Add-VariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                                Scenario = $scenarioName; RawDir = $rawDir; Name = 'obfuscated'; Role = 'hardened'
                                ArtifactDir = $obfDir; CheckKind = 'js'; ExpectedChecks = 11
                                CommandArgv = @('node', $testJs, (Join-Path $obfDir 'app.js'))
                                DisplayCommand = 'node fixtures/js-protect-demo/test.js <artifact>/app.js'
                                VerifyRequired = $true; CompareBase = $releaseDir; FunctionalNote = ''; Adapter = 'js-obfuscator'; Profile = ''
                                ProtectMeta = $null; HardenMeta = $obfMeta
                            }
                        }
                    }
                }
            }

            'js-large' {
                $fixtureDir = Join-Path $script:Root 'fixtures\js-protect-demo-large'
                $releaseDir = Join-Path $fixtureDir 'release'
                $testJs = Join-Path $fixtureDir 'test.js'
                $scenarioObj.fixture = 'fixtures/js-protect-demo-large/release'
                $scenarioObj.reference_variant = 'baseline'
                $scenarioObj.expected_checks = 23
                if (-not (Test-Path -LiteralPath $releaseDir) -or -not (Test-Path -LiteralPath $testJs)) {
                    $skipReason = 'fixtures/js-protect-demo-large fixture files missing'
                } elseif (-not $hasNode) {
                    $skipReason = 'node not found on PATH'
                } else {
                    $script:UsedTools.node = $true
                    [void]$commands.Add('nrea scan fixtures/js-protect-demo-large/release --json scan-baseline.json')
                    [void]$commands.Add('node fixtures/js-protect-demo-large/test.js fixtures/js-protect-demo-large/release/app.js')
                    [void]$commands.Add("nrea benchmark fixtures/js-protect-demo-large/release --command `"node fixtures/js-protect-demo-large/test.js <artifact>/app.js`" --runs $Runs --json benchmark-baseline.json")

                    Add-VariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        Scenario = $scenarioName; RawDir = $rawDir; Name = 'baseline'; Role = 'baseline'
                        ArtifactDir = $releaseDir; CheckKind = 'js'; ExpectedChecks = 23
                        CommandArgv = @('node', $testJs, (Join-Path $releaseDir 'app.js'))
                        DisplayCommand = 'node fixtures/js-protect-demo-large/test.js <artifact>/app.js'
                        VerifyRequired = $false; CompareBase = ''; FunctionalNote = ''; Adapter = ''; Profile = ''
                        ProtectMeta = $null; HardenMeta = $null
                    }

                    $protDir = Join-Path $script:WorkDir 'js-large-protected'
                    $protMeta = $null
                    try {
                        $protMeta = New-ProtectedVariantDir -RawDir $rawDir -SourceDir $releaseDir -OutDir $protDir
                        [void]$commands.Add('nrea protect fixtures/js-protect-demo-large/release --output <WORK>/js-large-protected --json protect.json')
                        [void]$commands.Add('nrea verify <WORK>/js-large-protected --json verify-protected.json')
                        [void]$commands.Add('nrea compare fixtures/js-protect-demo-large/release <WORK>/js-large-protected --json compare-protected.json')
                    } catch {
                        Add-FailedVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir `
                            -Name 'protected' -Role 'protected' -Message $_.Exception.Message -VerifyRequired $true -ExpectedChecks 23
                    }
                    if ($null -ne $protMeta) {
                        Add-VariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                            Scenario = $scenarioName; RawDir = $rawDir; Name = 'protected'; Role = 'protected'
                            ArtifactDir = $protDir; CheckKind = 'js'; ExpectedChecks = 23
                            CommandArgv = @('node', $testJs, (Join-Path $protDir 'app.js'))
                            DisplayCommand = 'node fixtures/js-protect-demo-large/test.js <artifact>/app.js'
                            VerifyRequired = $true; CompareBase = $releaseDir; FunctionalNote = ''; Adapter = ''; Profile = ''
                            ProtectMeta = $protMeta; HardenMeta = $null
                        }
                    }

                    if (-not $hasTerser) {
                        [void]$skippedVariants.Add([ordered]@{ name = 'terser'; reason = 'tools/js-hardening/node_modules/terser missing (run npm ci in tools/js-hardening)' })
                    } else {
                        $script:UsedTools.terser = $true
                        $terserDir = Join-Path $script:WorkDir 'js-large-terser'
                        $terserMeta = $null
                        try {
                            $terserMeta = New-HardenedVariantDir -RawDir $rawDir -SourceDir $releaseDir -OutDir $terserDir -Adapter 'js-terser' -VariantName 'terser'
                            [void]$commands.Add('nrea harden fixtures/js-protect-demo-large/release --output <WORK>/js-large-terser --adapter js-terser --target app.js --tool-dir tools/js-hardening --json harden-terser.json')
                            [void]$commands.Add('nrea verify <WORK>/js-large-terser --json verify-terser.json')
                            [void]$commands.Add('nrea compare fixtures/js-protect-demo-large/release <WORK>/js-large-terser --json compare-terser.json')
                        } catch {
                            Add-FailedVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir `
                                -Name 'terser' -Role 'hardened' -Message $_.Exception.Message -Adapter 'js-terser' -VerifyRequired $true -ExpectedChecks 23
                        }
                        if ($null -ne $terserMeta) {
                            Add-VariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                                Scenario = $scenarioName; RawDir = $rawDir; Name = 'terser'; Role = 'hardened'
                                ArtifactDir = $terserDir; CheckKind = 'js'; ExpectedChecks = 23
                                CommandArgv = @('node', $testJs, (Join-Path $terserDir 'app.js'))
                                DisplayCommand = 'node fixtures/js-protect-demo-large/test.js <artifact>/app.js'
                                VerifyRequired = $true; CompareBase = $releaseDir; FunctionalNote = ''; Adapter = 'js-terser'; Profile = ''
                                ProtectMeta = $null; HardenMeta = $terserMeta
                            }
                        }
                    }
                }
            }

            'wasm' {
                $fixtureDir = Join-Path $script:Root 'fixtures\js-protect-demo-wasm'
                $releaseDir = Join-Path $fixtureDir 'release'
                $baselineDir = Join-Path $fixtureDir 'baseline'
                $testJs = Join-Path $fixtureDir 'test.js'
                $scenarioObj.fixture = 'fixtures/js-protect-demo-wasm'
                $scenarioObj.reference_variant = 'wasm'
                $scenarioObj.expected_checks = 19
                if (-not (Test-Path -LiteralPath $releaseDir) -or -not (Test-Path -LiteralPath $baselineDir) -or -not (Test-Path -LiteralPath $testJs)) {
                    $skipReason = 'fixtures/js-protect-demo-wasm fixture files missing'
                } elseif (-not $hasNode) {
                    $skipReason = 'node not found on PATH'
                } else {
                    $script:UsedTools.node = $true
                    [void]$commands.Add('nrea scan fixtures/js-protect-demo-wasm/baseline --json scan-js-baseline.json')
                    [void]$commands.Add('nrea scan fixtures/js-protect-demo-wasm/release --json scan-wasm.json')
                    [void]$commands.Add('node fixtures/js-protect-demo-wasm/test.js fixtures/js-protect-demo-wasm/baseline')
                    [void]$commands.Add('node fixtures/js-protect-demo-wasm/test.js fixtures/js-protect-demo-wasm/release')

                    Add-VariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        Scenario = $scenarioName; RawDir = $rawDir; Name = 'js-baseline'; Role = 'comparison-baseline'
                        ArtifactDir = $baselineDir; CheckKind = 'js'; ExpectedChecks = 19
                        CommandArgv = @('node', $testJs, $baselineDir)
                        DisplayCommand = 'node fixtures/js-protect-demo-wasm/test.js <artifact>'
                        VerifyRequired = $false; CompareBase = ''; FunctionalNote = ''; Adapter = ''; Profile = ''
                        ProtectMeta = $null; HardenMeta = $null
                    }
                    Add-VariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        Scenario = $scenarioName; RawDir = $rawDir; Name = 'wasm'; Role = 'baseline'
                        ArtifactDir = $releaseDir; CheckKind = 'js'; ExpectedChecks = 19
                        CommandArgv = @('node', $testJs, $releaseDir)
                        DisplayCommand = 'node fixtures/js-protect-demo-wasm/test.js <artifact>'
                        VerifyRequired = $false; CompareBase = ''; FunctionalNote = ''; Adapter = ''; Profile = ''
                        ProtectMeta = $null; HardenMeta = $null
                    }

                    $protDir = Join-Path $script:WorkDir 'wasm-protected'
                    $protMeta = $null
                    try {
                        $protMeta = New-ProtectedVariantDir -RawDir $rawDir -SourceDir $releaseDir -OutDir $protDir
                        [void]$commands.Add('nrea protect fixtures/js-protect-demo-wasm/release --output <WORK>/wasm-protected --json protect.json')
                        [void]$commands.Add('nrea verify <WORK>/wasm-protected --json verify-wasm-protected.json')
                        [void]$commands.Add('nrea compare fixtures/js-protect-demo-wasm/release <WORK>/wasm-protected --json compare-wasm-protected.json')
                    } catch {
                        Add-FailedVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir `
                            -Name 'wasm-protected' -Role 'protected' -Message $_.Exception.Message -VerifyRequired $true -ExpectedChecks 19
                    }
                    if ($null -ne $protMeta) {
                        Add-VariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                            Scenario = $scenarioName; RawDir = $rawDir; Name = 'wasm-protected'; Role = 'protected'
                            ArtifactDir = $protDir; CheckKind = 'js'; ExpectedChecks = 19
                            CommandArgv = @('node', $testJs, $protDir)
                            DisplayCommand = 'node fixtures/js-protect-demo-wasm/test.js <artifact>'
                            VerifyRequired = $true; CompareBase = $releaseDir; FunctionalNote = ''; Adapter = ''; Profile = ''
                            ProtectMeta = $protMeta; HardenMeta = $null
                        }
                    }
                }
            }

            'dotnet' {
                $fixtureDir = Join-Path $script:Root 'fixtures\dotnet-demo'
                $releaseDir = Join-Path $fixtureDir 'artifacts\release'
                $singleDir = Join-Path $fixtureDir 'artifacts\hardened-singlefile'
                $releaseExe = Join-Path $releaseDir 'Nrea.Demo.exe'
                $scenarioObj.fixture = 'fixtures/dotnet-demo/artifacts/release'
                $scenarioObj.reference_variant = 'baseline'
                $scenarioObj.expected_checks = 24
                if (-not (Test-Path -LiteralPath $releaseExe)) {
                    $skipReason = 'fixtures/dotnet-demo/artifacts/release missing (gitignored; build with fixtures/dotnet-demo/build.ps1 and .NET SDK)'
                } elseif (-not $hasDotnet) {
                    $skipReason = 'dotnet not found on PATH (.NET runtime required to run Nrea.Demo.exe)'
                } else {
                    $script:UsedTools.dotnet = $true
                    [void]$commands.Add('nrea scan fixtures/dotnet-demo/artifacts/release --json scan-baseline.json')
                    [void]$commands.Add('fixtures/dotnet-demo/artifacts/release/Nrea.Demo.exe --self-test')
                    [void]$commands.Add("nrea benchmark fixtures/dotnet-demo/artifacts/release --command `"<artifact>/Nrea.Demo.exe --self-test`" --runs $Runs --json benchmark-baseline.json")

                    Add-VariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        Scenario = $scenarioName; RawDir = $rawDir; Name = 'baseline'; Role = 'baseline'
                        ArtifactDir = $releaseDir; CheckKind = 'dotnet'; ExpectedChecks = 24
                        CommandArgv = @($releaseExe, '--self-test')
                        DisplayCommand = '<artifact>/Nrea.Demo.exe --self-test'
                        VerifyRequired = $false; CompareBase = ''; FunctionalNote = ''; Adapter = ''; Profile = ''
                        ProtectMeta = $null; HardenMeta = $null
                    }

                    $protDir = Join-Path $script:WorkDir 'dotnet-protected'
                    $protMeta = $null
                    try {
                        $protMeta = New-ProtectedVariantDir -RawDir $rawDir -SourceDir $releaseDir -OutDir $protDir
                        [void]$commands.Add('nrea protect fixtures/dotnet-demo/artifacts/release --output <WORK>/dotnet-protected --json protect.json')
                        [void]$commands.Add('nrea verify <WORK>/dotnet-protected --json verify-protected.json')
                        [void]$commands.Add('nrea compare fixtures/dotnet-demo/artifacts/release <WORK>/dotnet-protected --json compare-protected.json')
                    } catch {
                        Add-FailedVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir `
                            -Name 'protected' -Role 'protected' -Message $_.Exception.Message -VerifyRequired $true -ExpectedChecks 24
                    }
                    if ($null -ne $protMeta) {
                        Add-VariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                            Scenario = $scenarioName; RawDir = $rawDir; Name = 'protected'; Role = 'protected'
                            ArtifactDir = $protDir; CheckKind = 'dotnet'; ExpectedChecks = 24
                            CommandArgv = @((Join-Path $protDir 'Nrea.Demo.exe'), '--self-test')
                            DisplayCommand = '<artifact>/Nrea.Demo.exe --self-test'
                            VerifyRequired = $true; CompareBase = $releaseDir; FunctionalNote = ''; Adapter = ''; Profile = ''
                            ProtectMeta = $protMeta; HardenMeta = $null
                        }
                    }

                    $singleExe = Join-Path $singleDir 'Nrea.Demo.exe'
                    if (-not (Test-Path -LiteralPath $singleExe)) {
                        [void]$skippedVariants.Add([ordered]@{ name = 'hardened-singlefile'; reason = 'fixtures/dotnet-demo/artifacts/hardened-singlefile missing (optional; build via fixtures/dotnet-demo/build-hardening.ps1)' })
                    } else {
                        [void]$commands.Add('nrea scan fixtures/dotnet-demo/artifacts/hardened-singlefile --json scan-hardened-singlefile.json')
                        [void]$commands.Add('fixtures/dotnet-demo/artifacts/hardened-singlefile/Nrea.Demo.exe --self-test')
                        [void]$commands.Add("nrea benchmark fixtures/dotnet-demo/artifacts/hardened-singlefile --command `"<artifact>/Nrea.Demo.exe --self-test`" --runs $Runs --json benchmark-hardened-singlefile.json")
                        Add-VariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                            Scenario = $scenarioName; RawDir = $rawDir; Name = 'hardened-singlefile'; Role = 'hardened-fixture'
                            ArtifactDir = $singleDir; CheckKind = 'dotnet'; ExpectedChecks = 24
                            CommandArgv = @($singleExe, '--self-test')
                            DisplayCommand = '<artifact>/Nrea.Demo.exe --self-test'
                            VerifyRequired = $false; CompareBase = $releaseDir; FunctionalNote = ''; Adapter = ''; Profile = ''
                            ProtectMeta = $null; HardenMeta = $null
                        }
                    }
                }
            }

            'native-audit' {
                $fixtureDir = Join-Path $script:Root 'fixtures\native-audit-demo'
                $releaseRoot = Join-Path $fixtureDir 'release'
                $baselineDir = Join-Path $releaseRoot 'baseline\win'
                $strippedDir = Join-Path $releaseRoot 'stripped\win'
                $baselineExe = Join-Path $baselineDir 'native-audit-debug.exe'
                $scenarioObj.fixture = 'fixtures/native-audit-demo/release'
                $scenarioObj.reference_variant = 'baseline-win'
                $scenarioObj.expected_checks = 5
                if ($env:OS -ne 'Windows_NT') {
                    $skipReason = 'PE self-test requires Windows (ELF/WSL variants are out of scope for this suite)'
                } elseif (-not (Test-Path -LiteralPath $baselineExe)) {
                    $skipReason = 'fixtures/native-audit-demo/release/baseline/win/native-audit-debug.exe missing'
                } else {
                    [void]$commands.Add('nrea scan fixtures/native-audit-demo/release/baseline/win --json scan-baseline-win.json')
                    [void]$commands.Add('fixtures/native-audit-demo/release/baseline/win/native-audit-debug.exe --self-test')
                    [void]$commands.Add("nrea benchmark fixtures/native-audit-demo/release/baseline/win --command `"<artifact>/native-audit-debug.exe --self-test`" --runs $Runs --json benchmark-baseline-win.json")

                    Add-VariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        Scenario = $scenarioName; RawDir = $rawDir; Name = 'baseline-win'; Role = 'baseline'
                        ArtifactDir = $baselineDir; CheckKind = 'native'; ExpectedChecks = 5
                        CommandArgv = @($baselineExe, '--self-test')
                        DisplayCommand = '<artifact>/native-audit-debug.exe --self-test'
                        VerifyRequired = $false; CompareBase = ''; FunctionalNote = ''; Adapter = ''; Profile = ''
                        ProtectMeta = $null; HardenMeta = $null
                    }

                    $protDir = Join-Path $script:WorkDir 'native-protected-baseline-win'
                    $protMeta = $null
                    try {
                        $protMeta = New-ProtectedVariantDir -RawDir $rawDir -SourceDir $baselineDir -OutDir $protDir
                        [void]$commands.Add('nrea protect fixtures/native-audit-demo/release/baseline/win --output <WORK>/native-protected-baseline-win --json protect.json')
                        [void]$commands.Add('nrea verify <WORK>/native-protected-baseline-win --json verify-protected-baseline-win.json')
                        [void]$commands.Add('nrea compare fixtures/native-audit-demo/release/baseline/win <WORK>/native-protected-baseline-win --json compare-protected-baseline-win.json')
                    } catch {
                        Add-FailedVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir `
                            -Name 'protected-baseline-win' -Role 'protected' -Message $_.Exception.Message -VerifyRequired $true -ExpectedChecks 5
                    }
                    if ($null -ne $protMeta) {
                        Add-VariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                            Scenario = $scenarioName; RawDir = $rawDir; Name = 'protected-baseline-win'; Role = 'protected'
                            ArtifactDir = $protDir; CheckKind = 'native'; ExpectedChecks = 5
                            CommandArgv = @((Join-Path $protDir 'native-audit-debug.exe'), '--self-test')
                            DisplayCommand = '<artifact>/native-audit-debug.exe --self-test'
                            VerifyRequired = $true; CompareBase = $baselineDir; FunctionalNote = ''; Adapter = ''; Profile = ''
                            ProtectMeta = $protMeta; HardenMeta = $null
                        }
                    }

                    $strippedExe = Join-Path $strippedDir 'native-audit-stripped.exe'
                    if (-not (Test-Path -LiteralPath $strippedExe)) {
                        [void]$skippedVariants.Add([ordered]@{ name = 'stripped-win'; reason = 'fixtures/native-audit-demo/release/stripped/win/native-audit-stripped.exe missing' })
                    } else {
                        [void]$commands.Add('nrea scan fixtures/native-audit-demo/release/stripped/win --json scan-stripped-win.json')
                        [void]$commands.Add('fixtures/native-audit-demo/release/stripped/win/native-audit-stripped.exe --self-test')
                        [void]$commands.Add("nrea benchmark fixtures/native-audit-demo/release/stripped/win --command `"<artifact>/native-audit-stripped.exe --self-test`" --runs $Runs --json benchmark-stripped-win.json")
                        Add-VariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                            Scenario = $scenarioName; RawDir = $rawDir; Name = 'stripped-win'; Role = 'hardened-fixture'
                            ArtifactDir = $strippedDir; CheckKind = 'native'; ExpectedChecks = 5
                            CommandArgv = @($strippedExe, '--self-test')
                            DisplayCommand = '<artifact>/native-audit-stripped.exe --self-test'
                            VerifyRequired = $false; CompareBase = $baselineDir; FunctionalNote = ''; Adapter = ''; Profile = ''
                            ProtectMeta = $null; HardenMeta = $null
                        }
                    }
                }
            }

            'python' {
                $fixtureDir = Join-Path $script:Root 'fixtures\python-demo'
                $buildScript = Join-Path $fixtureDir 'build_fixture.py'
                $scenarioObj.fixture = 'fixtures/python-demo'
                $scenarioObj.reference_variant = 'baseline'
                $scenarioObj.expected_checks = 10
                if (-not (Test-Path -LiteralPath $buildScript)) {
                    $skipReason = 'fixtures/python-demo/build_fixture.py missing'
                } elseif (-not $hasPython) {
                    $skipReason = 'python not found on PATH'
                } else {
                    $pyRelease = Join-Path $script:WorkDir 'python-release'
                    $build = Invoke-Capture -FilePath 'python' -Arguments @('fixtures\python-demo\build_fixture.py', '--out', $pyRelease) -WorkingDirectory $script:Root
                    $buildText = $build.Output
                    if ($buildText.Length -gt 0 -and -not $buildText.EndsWith("`n")) { $buildText += "`n" }
                    Write-Utf8NoBom -Path (Join-Path $rawDir 'build-python.txt') -Text (Scrub-Text $buildText)
                    if ($build.ExitCode -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $pyRelease 'app.py'))) {
                        [void]$scenarioFailures.Add('fixture build failed: python fixtures/python-demo/build_fixture.py exited with code ' + $build.ExitCode)
                    } else {
                        $script:UsedTools.python = $true
                        [void]$commands.Add('python fixtures/python-demo/build_fixture.py --out <WORK>/python-release')
                        [void]$commands.Add('nrea scan <WORK>/python-release --json scan-baseline.json')
                        [void]$commands.Add('python <WORK>/python-release/app.py --self-test')
                        [void]$commands.Add("nrea benchmark <WORK>/python-release --command `"python <artifact>/app.py --self-test`" --runs $Runs --json benchmark-baseline.json")

                        Add-VariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                            Scenario = $scenarioName; RawDir = $rawDir; Name = 'baseline'; Role = 'baseline'
                            ArtifactDir = $pyRelease; CheckKind = 'python'; ExpectedChecks = 10
                            CommandArgv = @('python', (Join-Path $pyRelease 'app.py'), '--self-test')
                            DisplayCommand = 'python <artifact>/app.py --self-test'
                            VerifyRequired = $false; CompareBase = ''; FunctionalNote = ''; Adapter = ''; Profile = ''
                            ProtectMeta = $null; HardenMeta = $null
                        }

                        $protDir = Join-Path $script:WorkDir 'python-protected'
                        $protMeta = $null
                        try {
                            $protMeta = New-ProtectedVariantDir -RawDir $rawDir -SourceDir $pyRelease -OutDir $protDir
                            [void]$commands.Add('nrea protect <WORK>/python-release --output <WORK>/python-protected --json protect.json')
                            [void]$commands.Add('nrea verify <WORK>/python-protected --json verify-protected.json')
                            [void]$commands.Add('nrea compare <WORK>/python-release <WORK>/python-protected --json compare-protected.json')
                        } catch {
                            Add-FailedVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir `
                                -Name 'protected' -Role 'protected' -Message $_.Exception.Message -VerifyRequired $true -ExpectedChecks 10
                        }
                        if ($null -ne $protMeta) {
                            $protApp = Join-Path $protDir 'app.py'
                            if (Test-Path -LiteralPath $protApp) {
                                Add-VariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                                    Scenario = $scenarioName; RawDir = $rawDir; Name = 'protected'; Role = 'protected'
                                    ArtifactDir = $protDir; CheckKind = 'python'; ExpectedChecks = 10
                                    CommandArgv = @('python', $protApp, '--self-test')
                                    DisplayCommand = 'python <artifact>/app.py --self-test'
                                    VerifyRequired = $true; CompareBase = $pyRelease; FunctionalNote = ''; Adapter = ''; Profile = ''
                                    ProtectMeta = $protMeta; HardenMeta = $null
                                }
                            } else {
                                $note = 'nrea protect removed the .py runtime entry (app.py) as a source exposure; no runnable self-test remains in the staged output'
                                [void]$commands.Add("nrea benchmark <WORK>/python-protected --runs $Runs --json benchmark-protected.json  # no --command: runtime entry removed")
                                Add-VariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                                    Scenario = $scenarioName; RawDir = $rawDir; Name = 'protected'; Role = 'protected'
                                    ArtifactDir = $protDir; CheckKind = 'python'; ExpectedChecks = 10
                                    CommandArgv = $null; DisplayCommand = ''
                                    VerifyRequired = $true; CompareBase = $pyRelease; FunctionalNote = $note; Adapter = ''; Profile = ''
                                    ProtectMeta = $protMeta; HardenMeta = $null
                                }
                            }
                        }
                    }
                }
            }
        }

        if ($skipReason) {
            $scenarioObj.skip_reason = $skipReason
            Write-Utf8NoBom -Path (Join-Path $rawDir 'skip.txt') -Text ("SKIP: $skipReason`n")
            Write-Host "SKIP $scenarioName`: $skipReason"
        }

        $scenarioObj.variants = @($variantResults)
        $scenarioObj.skipped_variants = @($skippedVariants)
        if ($skipReason) {
            $scenarioObj.status = 'SKIP'
        } elseif ($scenarioFailures.Count -gt 0) {
            $scenarioObj.status = 'FAIL'
        } else {
            $scenarioObj.status = 'PASS'
        }
        $scenarioObj.failure_messages = @($scenarioFailures)

        if ($scenarioObj.reference_variant) {
            foreach ($v in $variantResults) {
                if ($v.name -eq $scenarioObj.reference_variant -and $null -ne $v.scan -and $null -ne $v.scan.findings_total) {
                    $scenarioObj.findings_before_total = [int]$v.scan.findings_total
                    break
                }
            }
        }

        if ($commands.Count -gt 0) {
            Write-Utf8NoBom -Path (Join-Path $rawDir 'commands.txt') -Text ((@($commands) -join "`n") + "`n")
        }

        [void]$scenarioResults.Add($scenarioObj)
        Write-Host ("  -> {0} ({1} variant(s), {2} skipped variant(s))" -f $scenarioObj.status, @($variantResults).Count, @($skippedVariants).Count)
    }

    # Clean temp work dir now and verify cleanup; raw evidence is already in the repo.
    $tempCleanupOk = Remove-WorkDirectory
    if (-not $tempCleanupOk) {
        [void]$cleanupFailures.Add('temporary work directory was not removed')
    }

    # -----------------------------------------------------------------------
    # Build summary.json
    # -----------------------------------------------------------------------
    $toolchains = [ordered]@{}
    $nreaVer = Invoke-Capture -FilePath $nrea -Arguments @('--version') -WorkingDirectory $script:Root
    $toolchains.nrea = $nreaVer.Output
    if ($script:UsedTools.node) {
        $toolchains.node = (Invoke-Capture -FilePath 'node' -Arguments @('--version') -WorkingDirectory $script:Root).Output
    }
    if ($script:UsedTools.python) {
        $toolchains.python = (Invoke-Capture -FilePath 'python' -Arguments @('--version') -WorkingDirectory $script:Root).Output
    }
    if ($script:UsedTools.dotnet) {
        $toolchains.dotnet = (Invoke-Capture -FilePath 'dotnet' -Arguments @('--version') -WorkingDirectory $script:Root).Output
    }
    if ($script:UsedTools.terser) {
        $tp = Join-Path $jsToolsDir 'node_modules\terser\package.json'
        if (Test-Path -LiteralPath $tp) {
            $toolchains.terser = [string](((Read-Utf8 $tp) | ConvertFrom-Json).version)
        }
    }
    if ($script:UsedTools.javascript_obfuscator) {
        $op = Join-Path $jsToolsDir 'node_modules\javascript-obfuscator\package.json'
        if (Test-Path -LiteralPath $op) {
            $toolchains.javascript_obfuscator = [string](((Read-Utf8 $op) | ConvertFrom-Json).version)
        }
    }
    $toolchains.powershell = $PSVersionTable.PSVersion.ToString()
    $toolchains.os = [System.Environment]::OSVersion.VersionString

    $totals = [ordered]@{
        scenarios_total = @($scenarioResults).Count
        scenarios_executed = 0
        scenarios_skipped = 0
        scenarios_failed = 0
        variants_executed = 0
        variants_failed = 0
        variants_skipped = 0
        functional_variants_measured = 0
        functional_variants_not_measured = 0
        functional_runs_total = 0
        functional_runs_passed = 0
    }
    foreach ($sc in $scenarioResults) {
        if ($sc.status -eq 'SKIP') { $totals.scenarios_skipped = [int]$totals.scenarios_skipped + 1 }
        else { $totals.scenarios_executed = [int]$totals.scenarios_executed + 1 }
        if ($sc.status -eq 'FAIL') { $totals.scenarios_failed = [int]$totals.scenarios_failed + 1 }
        $totals.variants_skipped = [int]$totals.variants_skipped + @($sc.skipped_variants).Count
        foreach ($v in @($sc.variants)) {
            $totals.variants_executed = [int]$totals.variants_executed + 1
            if ($v.status -eq 'FAIL') { $totals.variants_failed = [int]$totals.variants_failed + 1 }
            if ($v.functional.measurement -eq 'MEASURED') {
                $totals.functional_variants_measured = [int]$totals.functional_variants_measured + 1
                if ($null -ne $v.functional.runs) {
                    $totals.functional_runs_total = [int]$totals.functional_runs_total + [int]$v.functional.runs
                    $totals.functional_runs_passed = [int]$totals.functional_runs_passed + [int]$v.functional.passed_runs
                }
            } else {
                $totals.functional_variants_not_measured = [int]$totals.functional_variants_not_measured + 1
            }
        }
    }

    $commandLine = 'powershell -ExecutionPolicy Bypass -File scripts/regression-benchmarks.ps1'
    if ($Runs -ne 10) { $commandLine += " -Runs $Runs" }
    if ($SkipBuild) { $commandLine += ' -SkipBuild' }
    if ($Scenario -and $Scenario.Count -gt 0) { $commandLine += (' -Scenario ' + ($Scenario -join ',')) }

    $summary = [ordered]@{
        schema_version = '1.0'
        suite = 'regression-benchmarks'
        label = 'MEASURED'
        generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        command = $commandLine
        runs_per_variant = $Runs
        nrea_build = $buildMode
        temp_cleanup = $(if ($tempCleanupOk) { 'ok' } else { 'failed' })
        toolchains = $toolchains
        totals = $totals
        scenarios = @($scenarioResults)
        dashboard = 'benchmarks/results/regression-benchmarks-dashboard.html'
        notes = @(
            'MEASURED values come from actual runs on this machine; wall-clock timings vary with machine load and are dominated by runtime startup (Node, Python, .NET) on these small fixtures.',
            'Peak memory is the maximum working-set/RSS sampled every 5 ms by nrea benchmark during the functional runs; spikes shorter than the sampling interval may be missed. Memory is NOT MEASURED when no command was provided.',
            'Functional checks and scan findings are deterministic; timing and memory are single-machine samples, not a speedup or penalty claim.',
            'nrea protect copies runtime files byte-identically and writes a manifest unless files are removed; js-terser/js-obfuscator variants rewrite app.js via nrea harden.',
            'The python protected tree has no runnable entry point because nrea protect removes .py source files (including app.py); its functional/runtime/memory result is NOT MEASURED rather than a pass.',
            'No paid LLM calls or network services are used by this suite.'
        )
    }

    $summaryPath = Join-Path $rawRoot 'summary.json'
    Write-Utf8NoBom -Path $summaryPath -Text (($summary | ConvertTo-Json -Depth 14) + "`n")

    # Scrub and validate all raw evidence (json/txt) before rendering the dashboard.
    foreach ($file in @(Get-ChildItem -LiteralPath $rawRoot -Recurse -File)) {
        if ($file.Extension -in @('.json', '.txt')) {
            $text = Read-Utf8 $file.FullName
            $scrubbed = Scrub-Text $text
            if ($scrubbed -ne $text) {
                Write-Utf8NoBom -Path $file.FullName -Text $scrubbed
            }
            if ($file.Extension -eq '.json') {
                try { $null = (Read-Utf8 $file.FullName) | ConvertFrom-Json }
                catch { throw "scrubbed JSON is invalid: $($file.Name)" }
            }
        }
    }
    foreach ($file in @(Get-ChildItem -LiteralPath $rawRoot -Recurse -File)) {
        if ($file.Extension -in @('.json', '.txt')) {
            Assert-Hygiene -Path $file.FullName -Label ("raw evidence " + $file.Directory.Name + '/' + $file.Name)
        }
    }

    # -----------------------------------------------------------------------
    # Dashboard: nrea report for a representative scenario + suite summary table.
    # -----------------------------------------------------------------------
    Write-Host '== rendering dashboard =='
    $repScenario = $null
    $repRef = $null
    foreach ($sc in $scenarioResults) {
        if ($sc.status -eq 'SKIP') { continue }
        if ($sc.reference_variant) {
            $candidate = Join-Path (Join-Path $rawRoot $sc.name) ("scan-$($sc.reference_variant).json")
            if (Test-Path -LiteralPath $candidate) {
                $repScenario = $sc
                $repRef = $sc.reference_variant
                break
            }
        }
    }
    if ($null -eq $repScenario) {
        throw 'no executed scenario with a baseline scan is available to render the dashboard'
    }
    $repRaw = Join-Path $rawRoot $repScenario.name
    $repInput = Join-Path $repRaw ("scan-$repRef.json")
    $reportArgs = @('report', '--input', $repInput, '--format', 'html', '--output', $dashboard)
    $repVariant = $null
    foreach ($v in @($repScenario.variants)) {
        if ($v.name -eq $repRef) { continue }
        if ($null -ne $v.evidence -and $v.evidence.Contains('benchmark')) { $repVariant = $v; break }
    }
    if ($null -ne $repVariant) {
        $protectPath = Join-Path $repRaw 'protect.json'
        if (Test-Path -LiteralPath $protectPath) { $reportArgs += @('--protect', $protectPath) }
        $comparePath = Join-Path $repRaw ("compare-$($repVariant.name).json")
        if (Test-Path -LiteralPath $comparePath) { $reportArgs += @('--compare', $comparePath) }
        $verifyPath = Join-Path $repRaw ("verify-$($repVariant.name).json")
        if (Test-Path -LiteralPath $verifyPath) { $reportArgs += @('--verify', $verifyPath) }
        $benchPath = Join-Path $repRaw ("benchmark-$($repVariant.name).json")
        if (Test-Path -LiteralPath $benchPath) { $reportArgs += @('--benchmark', $benchPath) }
    }
    $reportRes = Invoke-Nrea -Arguments $reportArgs -AllowedExitCodes @(0)
    if (-not (Test-Path -LiteralPath $dashboard)) { throw 'nrea report did not write the dashboard' }

    $summaryFresh = (Read-Utf8 $summaryPath) | ConvertFrom-Json
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<!-- regression-benchmarks-summary:start -->')
    [void]$sb.AppendLine('<section id="regression-benchmarks-summary" style="margin:24px;padding:16px;border:1px solid #cbd5e1;border-radius:8px;font-family:system-ui,sans-serif;color:#0f172a;">')
    [void]$sb.AppendLine('<h2 style="margin-top:0;">Regression benchmark suite summary</h2>')
    [void]$sb.AppendLine('<p style="font-size:13px;color:#334155;">This table is generated by <code>scripts/regression-benchmarks.ps1</code> from <code>benchmarks/raw/regression-benchmarks/summary.json</code>; the NREA report above is the <code>nrea report</code> rendering for the representative scenario <strong>' + (ConvertTo-HtmlText $repScenario.name) + '</strong> (reference variant <code>' + (ConvertTo-HtmlText $repRef) + '</code>, comparison variant <code>' + (ConvertTo-HtmlText $(if ($null -ne $repVariant) { $repVariant.name } else { 'none' })) + '</code>). Labels: MEASURED = observed run; NOT MEASURED = not measurable with the current command/artifact.</p>')
    [void]$sb.AppendLine('<p style="font-size:13px;color:#334155;">Runs per variant: <strong>' + [int]$summaryFresh.runs_per_variant + '</strong>. Generated (UTC): ' + (ConvertTo-HtmlText $summaryFresh.generated_utc) + '. Scenarios executed: ' + [int]$summaryFresh.totals.scenarios_executed + ', skipped: ' + [int]$summaryFresh.totals.scenarios_skipped + ', failed: ' + [int]$summaryFresh.totals.scenarios_failed + '.</p>')
    [void]$sb.AppendLine('<h3>Scenario overview</h3>')
    [void]$sb.AppendLine('<table style="border-collapse:collapse;width:100%;font-size:13px;"><thead><tr><th style="text-align:left;border:1px solid #cbd5e1;padding:4px 6px;">Scenario</th><th style="text-align:left;border:1px solid #cbd5e1;padding:4px 6px;">Fixture</th><th style="text-align:left;border:1px solid #cbd5e1;padding:4px 6px;">Reference variant</th><th style="text-align:right;border:1px solid #cbd5e1;padding:4px 6px;">Findings before (reference)</th><th style="text-align:left;border:1px solid #cbd5e1;padding:4px 6px;">Status</th><th style="text-align:left;border:1px solid #cbd5e1;padding:4px 6px;">Skipped variants / reason</th></tr></thead><tbody>')
    foreach ($sc in @($summaryFresh.scenarios)) {
        $skipText = ''
        if ($sc.skip_reason) {
            $skipText = 'scenario skipped: ' + [string]$sc.skip_reason
        } else {
            $parts = @()
            foreach ($sv in @($sc.skipped_variants)) { $parts += ($sv.name + ': ' + $sv.reason) }
            $skipText = ($parts -join '; ')
        }
        $beforeText = 'NOT MEASURED'
        if ($null -ne $sc.findings_before_total) { $beforeText = [string]$sc.findings_before_total }
        [void]$sb.AppendLine('<tr><td style="border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $sc.name) + '</td><td style="border:1px solid #cbd5e1;padding:4px 6px;"><code>' + (ConvertTo-HtmlText $sc.fixture) + '</code></td><td style="border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $sc.reference_variant) + '</td><td style="text-align:right;border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $beforeText) + '</td><td style="border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $sc.status) + '</td><td style="border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $skipText) + '</td></tr>')
    }
    [void]$sb.AppendLine('</tbody></table>')
    [void]$sb.AppendLine('<h3 style="margin-top:16px;">Variant measurements</h3>')
    [void]$sb.AppendLine('<table style="border-collapse:collapse;width:100%;font-size:13px;"><thead><tr><th style="text-align:left;border:1px solid #cbd5e1;padding:4px 6px;">Scenario</th><th style="text-align:left;border:1px solid #cbd5e1;padding:4px 6px;">Variant</th><th style="text-align:left;border:1px solid #cbd5e1;padding:4px 6px;">Role</th><th style="text-align:left;border:1px solid #cbd5e1;padding:4px 6px;">Status</th><th style="text-align:left;border:1px solid #cbd5e1;padding:4px 6px;">Functional checks</th><th style="text-align:left;border:1px solid #cbd5e1;padding:4px 6px;">Runs passed</th><th style="text-align:right;border:1px solid #cbd5e1;padding:4px 6px;">Median ms</th><th style="text-align:left;border:1px solid #cbd5e1;padding:4px 6px;">Min/Max ms</th><th style="text-align:right;border:1px solid #cbd5e1;padding:4px 6px;">Peak memory KiB</th><th style="text-align:right;border:1px solid #cbd5e1;padding:4px 6px;">Artifact bytes</th><th style="text-align:right;border:1px solid #cbd5e1;padding:4px 6px;">Scan findings (after)</th><th style="text-align:left;border:1px solid #cbd5e1;padding:4px 6px;">Verify</th></tr></thead><tbody>')
    foreach ($sc in @($summaryFresh.scenarios)) {
        if (@($sc.variants).Count -eq 0) {
            [void]$sb.AppendLine('<tr><td style="border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $sc.name) + '</td><td colspan="11" style="border:1px solid #cbd5e1;padding:4px 6px;">SKIP: ' + (ConvertTo-HtmlText $(if ($sc.skip_reason) { $sc.skip_reason } else { 'no variants executed' })) + '</td></tr>')
            continue
        }
        foreach ($v in @($sc.variants)) {
            $funcText = 'NOT MEASURED'
            if ($v.functional.measurement -eq 'MEASURED') {
                $funcText = 'MEASURED: ' + [string]$v.functional.self_test_checks + '/' + [string]$v.functional.expected_checks + ' checks'
            } elseif ($v.functional.reason) {
                $funcText = 'NOT MEASURED: ' + [string]$v.functional.reason
            }
            $runsText = 'NOT MEASURED'
            if ($v.functional.measurement -eq 'MEASURED' -and $null -ne $v.functional.runs) {
                $runsText = [string]$v.functional.passed_runs + '/' + [string]$v.functional.runs + ' MEASURED'
            }
            $medianText = 'NOT MEASURED'
            if ($v.functional.measurement -eq 'MEASURED' -and $null -ne $v.functional.median_ms) { $medianText = [string]$v.functional.median_ms }
            $minMaxText = 'NOT MEASURED'
            if ($v.functional.measurement -eq 'MEASURED' -and $null -ne $v.functional.min_ms) { $minMaxText = [string]$v.functional.min_ms + ' / ' + [string]$v.functional.max_ms }
            $memText = 'NOT MEASURED'
            if ($null -ne $v.memory_peak_kb) { $memText = [string]$v.memory_peak_kb }
            $bytesText = 'NOT MEASURED'
            if ($null -ne $v.artifact_bytes) { $bytesText = [string]$v.artifact_bytes }
            $findingsText = 'NOT MEASURED'
            if ($null -ne $v.scan -and $null -ne $v.scan.findings_total) { $findingsText = [string]$v.scan.findings_total }
            $verifyText = 'n/a'
            if ($v.verify.required) {
                if ($v.verify.ok -eq $true) { $verifyText = 'ok' } else { $verifyText = 'FAIL' }
            }
            [void]$sb.AppendLine('<tr><td style="border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $sc.name) + '</td><td style="border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $v.name) + '</td><td style="border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $v.role) + '</td><td style="border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $v.status) + '</td><td style="border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $funcText) + '</td><td style="border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $runsText) + '</td><td style="text-align:right;border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $medianText) + '</td><td style="border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $minMaxText) + '</td><td style="text-align:right;border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $memText) + '</td><td style="text-align:right;border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $bytesText) + '</td><td style="text-align:right;border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $findingsText) + '</td><td style="border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $verifyText) + '</td></tr>')
        }
    }
    [void]$sb.AppendLine('</tbody></table>')
    [void]$sb.AppendLine('<p style="font-size:12px;color:#475569;">Findings before = scan total of the reference variant (baseline artifact); findings after = scan total of each variant artifact. Honest limitations: single machine/load; small synthetic fixtures; Node/Python/.NET startup dominates wall-clock; memory sampling interval is 5 ms; see <code>docs/regression-benchmarks.md</code>.</p>')
    [void]$sb.AppendLine('</section>')
    [void]$sb.AppendLine('<!-- regression-benchmarks-summary:end -->')
    $summaryHtml = $sb.ToString()

    $htmlText = Read-Utf8 $dashboard
    $idx = $htmlText.LastIndexOf('</body>', [System.StringComparison]::OrdinalIgnoreCase)
    if ($idx -ge 0) { $htmlText = $htmlText.Substring(0, $idx) + $summaryHtml + "`n" + $htmlText.Substring($idx) }
    else { $htmlText = $htmlText + "`n" + $summaryHtml }
    Write-Utf8NoBom -Path $dashboard -Text $htmlText
    $htmlScrubbed = Scrub-Text (Read-Utf8 $dashboard)
    Write-Utf8NoBom -Path $dashboard -Text $htmlScrubbed
    Assert-Hygiene -Path $dashboard -Label 'dashboard benchmarks/results/regression-benchmarks-dashboard.html'

    # -----------------------------------------------------------------------
    # Console summary table
    # -----------------------------------------------------------------------
    Write-Host ''
    Write-Host ("== regression benchmark summary (runs per variant: {0}) ==" -f $Runs)
    $fmt = "{0,-13} {1,-21} {2,-5} {3,-22} {4,-13} {5,-11} {6,-13} {7,-14} {8,-9} {9,-9} {10,-6}"
    Write-Host ($fmt -f 'SCENARIO', 'VARIANT', 'STATE', 'FUNCTIONAL_CHECKS', 'RUNS', 'MEDIAN_MS', 'MIN/MAX_MS', 'PEAK_MEM_KIB', 'BYTES', 'FINDINGS', 'VERIFY')
    foreach ($sc in $scenarioResults) {
        if (@($sc.variants).Count -eq 0) {
            $reason = $sc.skip_reason
            if (-not $reason) { $reason = 'no variants executed' }
            Write-Host ($fmt -f $sc.name, '(skipped)', $sc.status, ('NOT MEASURED'), 'NOT MEASURED', 'NOT MEASURED', 'NOT MEASURED', 'NOT MEASURED', 'NOT MEASURED', 'NOT MEASURED', 'n/a')
            Write-Host ("  SKIP {0}: {1}" -f $sc.name, $reason)
            continue
        }
        foreach ($v in @($sc.variants)) {
            $checksText = 'NOT MEASURED'
            if ($v.functional.measurement -eq 'MEASURED') { $checksText = 'MEASURED:' + [string]$v.functional.self_test_checks + '/' + [string]$v.functional.expected_checks }
            $runsText = 'NOT MEASURED'
            if ($v.functional.measurement -eq 'MEASURED' -and $null -ne $v.functional.runs) { $runsText = [string]$v.functional.passed_runs + '/' + [string]$v.functional.runs }
            $medianText = 'NOT MEASURED'
            if ($v.functional.measurement -eq 'MEASURED' -and $null -ne $v.functional.median_ms) { $medianText = [string]$v.functional.median_ms }
            $minMaxText = 'NOT MEASURED'
            if ($v.functional.measurement -eq 'MEASURED' -and $null -ne $v.functional.min_ms) { $minMaxText = [string]$v.functional.min_ms + '/' + [string]$v.functional.max_ms }
            $memText = 'NOT MEASURED'
            if ($null -ne $v.memory_peak_kb) { $memText = [string]$v.memory_peak_kb }
            $bytesText = 'NOT MEASURED'
            if ($null -ne $v.artifact_bytes) { $bytesText = [string]$v.artifact_bytes }
            $findingsText = 'n/a'
            if ($null -ne $v.scan -and $null -ne $v.scan.findings_total) { $findingsText = [string]$v.scan.findings_total }
            $verifyText = 'n/a'
            if ($v.verify.required) {
                if ($v.verify.ok -eq $true) { $verifyText = 'ok' } else { $verifyText = 'FAIL' }
            }
            Write-Host ($fmt -f $sc.name, $v.name, $v.status, $checksText, $runsText, $medianText, $minMaxText, $memText, $bytesText, $findingsText, $verifyText)
            if ($v.status -eq 'FAIL') {
                foreach ($f in @($v.failures)) { Write-Host ("  FAIL {0}/{1}: {2}" -f $sc.name, $v.name, $f) }
            }
        }
        foreach ($sv in @($sc.skipped_variants)) {
            Write-Host ("  SKIP {0}/{1}: {2}" -f $sc.name, $sv.name, $sv.reason)
        }
        if ($sc.status -eq 'SKIP' -and $sc.skip_reason) {
            Write-Host ("  SKIP {0}: {1}" -f $sc.name, $sc.skip_reason)
        }
        foreach ($fm in @($sc.failure_messages)) {
            if ($sc.status -eq 'FAIL') { Write-Host ("  FAIL {0}: {1}" -f $sc.name, $fm) }
        }
    }
    Write-Host ''
    Write-Host ("raw evidence: benchmarks/raw/regression-benchmarks/summary.json")
    Write-Host ("dashboard:    benchmarks/results/regression-benchmarks-dashboard.html")
    Write-Host ("temp cleanup: " + $(if ($tempCleanupOk) { 'ok' } else { 'FAILED' }))

    $exitCode = 0
    foreach ($sc in $scenarioResults) {
        if ($sc.status -eq 'FAIL') { $exitCode = 1 }
    }
    if ($cleanupFailures.Count -gt 0) { $exitCode = 1 }
    exit $exitCode
} finally {
    if (-not (Remove-WorkDirectory)) {
        Write-Host ("WARNING: temporary work directory could not be removed: " + $script:WorkDir)
    }
}
