# Reproducible functional / performance / memory regression benchmark suite for NREA.
#
# Measures existing first-party fixtures before/after NREA protection (nrea protect)
# and hardening (nrea harden js-terser / js-obfuscator), plus fixture-provided
# hardened/stripped variants where present. Also covers cycle-8 surfaces:
#   - Electron fuse adapter scans (default-insecure vs hardened synthetic binaries)
#   - Android APK/DEX adapter scans (debug-DEX fixture APK vs clean stripped control)
#   - Unreal IoStore adapter scans (unencrypted fixture vs encrypted/corrupt controls)
#   - Tauri v2 adapter scans (cycle-10: insecure vs hardened synthetic fixture trees)
#   - Unity IL2CPP metadata adapter scans (cycle-10: clean, leaky and corrupt-magic controls)
#   - Unity AssetBundle (UnityFS) adapter scans (fixture directory, single uncompressed bundle, single LZ4 placeholder)
#   - Web Shield release-bundle adapter scans (cycle-13: fixture release, clean control, single bundle)
#   - Secure Architecture adapter scans (cycle-13: insecure vs secure synthetic source trees)
#   - Asset Vault streaming encrypt/decrypt/keyring/rotate wall-clock timings + SHA checks
#   - AI statistics summarizer runtime, counts, Clopper-Pearson CIs and determinism
# No paid LLM calls, no network services.
#
# For every scenario/variant:
#   - copies/stages into a unique temp directory (never modifies repo fixtures)
#   - runs the fixture functional self-test once (raw functional-<variant>.txt)
#   - runs `nrea scan` or the relevant optional adapter (raw scan-<variant>.json)
#   - runs `nrea protect` / `nrea harden` and `nrea verify` / `nrea compare` where meaningful
#   - runs `nrea benchmark --command ... --runs N` (raw benchmark-<variant>.json;
#     wall-clock ms and peak working set labelled MEASURED / NOT MEASURED), or an
#     honest Stopwatch wall-clock loop for asset/AI operations (memory NOT MEASURED)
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
$script:AssetRuns = [Math]::Max(1, [Math]::Min($Runs, 5))
$script:AiRuns = [Math]::Max(2, [Math]::Min($Runs, 10))
$script:ForbiddenValues = New-Object System.Collections.ArrayList
$script:AdapterVersions = [ordered]@{}

if ($Runs -lt 1 -or $Runs -gt 50) {
    [Console]::Error.WriteLine('Runs must be between 1 and 50 (nrea benchmark clamps runs to 1..50).')
    exit 2
}

$allScenarioNames = @(
    'js-small', 'js-large', 'wasm', 'dotnet', 'native-audit', 'python',
    'electron-fuses', 'android-dex', 'unreal-iostore', 'tauri-v2', 'unity-il2cpp', 'unity-assetbundle',
    'web-shield', 'secure-architecture',
    'asset-vault', 'ai-statistics'
)
$selected = @($allScenarioNames)
$isPartialRun = [bool]($Scenario -and $Scenario.Count -gt 0)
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
    foreach ($forbidden in @($script:ForbiddenValues)) {
        if ($forbidden -and $text.IndexOf([string]$forbidden, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            throw "key material leaked in $Label"
        }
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
    param([string]$Path, [int64]$FallbackBytes = -1)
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
    $filesScanned = 0
    if ($null -ne $j.PSObject.Properties['files_scanned'] -and $null -ne $j.files_scanned) {
        $filesScanned = [int]$j.files_scanned
    } elseif ($null -ne $j.PSObject.Properties['binaries_inspected'] -and $null -ne $j.binaries_inspected) {
        $filesScanned = [int]$j.binaries_inspected
    } else {
        $fs = 0
        if ($null -ne $j.PSObject.Properties['archives_scanned'] -and $null -ne $j.archives_scanned) { $fs += [int]$j.archives_scanned }
        if ($null -ne $j.PSObject.Properties['containers_scanned'] -and $null -ne $j.containers_scanned) { $fs += [int]$j.containers_scanned }
        $filesScanned = $fs
    }
    $totalBytes = 0
    if ($null -ne $j.PSObject.Properties['total_bytes'] -and $null -ne $j.total_bytes) {
        $totalBytes = [int64]$j.total_bytes
    } elseif ($FallbackBytes -ge 0) {
        $totalBytes = [int64]$FallbackBytes
    }
    $targetKind = $null
    if ($null -ne $j.PSObject.Properties['target_kind']) { $targetKind = [string]$j.target_kind }
    $toolName = $null
    $toolVersion = $null
    if ($null -ne $j.PSObject.Properties['tool'] -and $null -ne $j.tool) {
        if ($null -ne $j.tool.PSObject.Properties['name']) { $toolName = [string]$j.tool.name }
        if ($null -ne $j.tool.PSObject.Properties['version']) { $toolVersion = [string]$j.tool.version }
    }
    return [ordered]@{
        files_scanned = $filesScanned
        total_bytes = $totalBytes
        findings_total = $total
        findings_by_severity = $sev
        findings_by_rule = $byRule
        target_kind = $targetKind
        adapter_tool = $toolName
        adapter_version = $toolVersion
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

function Get-FileSha256 {
    param([string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = [System.IO.File]::OpenRead($Path)
        try {
            $hash = $sha.ComputeHash($fs)
        } finally {
            $fs.Dispose()
        }
    } finally {
        $sha.Dispose()
    }
    $hex = ''
    foreach ($b in $hash) { $hex += $b.ToString('x2') }
    return $hex
}

function Get-TestPassCount {
    param([string]$Text)
    if (-not $Text) { return $null }
    $m = [regex]::Match($Text, '(?m)\bpass\s+(\d+)\s*$')
    if ($m.Success) { return [int]$m.Groups[1].Value }
    return $null
}

function Get-TimingStats {
    param([int64[]]$RawMs)
    $arr = @()
    foreach ($v in @($RawMs)) {
        if ($null -ne $v) { $arr += [int64]$v }
    }
    if ($arr.Count -eq 0) {
        return @{ runs = 0; raw_run_ms = @(); min_ms = $null; median_ms = $null; max_ms = $null }
    }
    $sorted = @($arr | Sort-Object)
    $n = $sorted.Count
    $median = $sorted[[int][Math]::Floor($n / 2)]
    return @{
        runs = $n
        raw_run_ms = $arr
        min_ms = [int64]$sorted[0]
        median_ms = [int64]$median
        max_ms = [int64]$sorted[$n - 1]
    }
}

function Compare-RuleCounts {
    param($Expected, $Actual)
    $exp = @{}
    if ($null -ne $Expected) {
        foreach ($k in @($Expected.Keys)) { $exp[[string]$k] = [int]$Expected[$k] }
    }
    $act = @{}
    if ($null -ne $Actual) {
        foreach ($k in @($Actual.Keys)) { $act[[string]$k] = [int]$Actual[$k] }
    }
    $keys = @(@($exp.Keys) + @($act.Keys) | Sort-Object -Unique)
    foreach ($k in $keys) {
        $e = 0
        if ($exp.ContainsKey($k)) { $e = [int]$exp[$k] }
        $a = 0
        if ($act.ContainsKey($k)) { $a = [int]$act[$k] }
        if ($e -ne $a) { return $false }
    }
    return $true
}

function Invoke-TimedCapture {
    param(
        [string]$FilePath,
        [string[]]$Arguments = @(),
        [string]$WorkingDirectory = $script:Root
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $res = Invoke-Capture -FilePath $FilePath -Arguments $Arguments -WorkingDirectory $WorkingDirectory
    $sw.Stop()
    return [pscustomobject]@{
        Result = $res
        ElapsedMs = [int64][Math]::Round($sw.Elapsed.TotalMilliseconds)
        PreciseMs = [Math]::Round($sw.Elapsed.TotalMilliseconds, 3)
    }
}

function Get-DirFileStats {
    param([string]$Path)
    $files = @(Get-ChildItem -LiteralPath $Path -Recurse -File -ErrorAction SilentlyContinue)
    $bytes = [int64]0
    foreach ($f in $files) { $bytes += [int64]$f.Length }
    return @{ files = $files.Count; bytes = $bytes }
}

function Write-JsonFile {
    param([string]$Path, $Object)
    Write-Utf8NoBom -Path $Path -Text (($Object | ConvertTo-Json -Depth 12) + "`n")
}

function New-MeasuredVariant {
    param(
        [string]$Name,
        [string]$Role,
        [int]$ArtifactFiles = 0,
        [int64]$ArtifactBytes = 0,
        [int]$SelfTestExitCode = 0,
        [int]$SelfTestChecks = 0,
        [int]$ExpectedChecks = 0,
        [bool]$SelfTestPassed = $true,
        [int64[]]$RawRunMs = @(),
        [int]$PassedRuns = 0,
        [int]$FailedRuns = 0,
        $Scan = $null,
        $Details = $null,
        $Evidence = $null,
        [string[]]$Failures = @(),
        [string]$CommandDisplay = '',
        [string]$TimingMethod = '',
        [string]$MemoryMeasurement = 'NOT MEASURED',
        $MemoryPeakKb = $null,
        [string]$Adapter = $null,
        [string]$Profile = $null
    )
    $stats = Get-TimingStats -RawMs $RawRunMs
    $functional = [ordered]@{
        measurement = 'MEASURED'
        reason = $null
        self_test_exit_code = $SelfTestExitCode
        self_test_checks = $SelfTestChecks
        expected_checks = $ExpectedChecks
        self_test_passed = $SelfTestPassed
        runs = $stats.runs
        passed_runs = $PassedRuns
        failed_runs = $FailedRuns
        raw_run_ms = @($stats.raw_run_ms | ForEach-Object { [int64]$_ })
        min_ms = $stats.min_ms
        median_ms = $stats.median_ms
        max_ms = $stats.max_ms
        timing_method = $TimingMethod
    }
    $adapterVal = $null
    if ($Adapter) { $adapterVal = $Adapter }
    $profileVal = $null
    if ($Profile) { $profileVal = $Profile }
    return [ordered]@{
        name = $Name
        role = $Role
        status = $(if (@($Failures).Count -eq 0) { 'PASS' } else { 'FAIL' })
        adapter = $adapterVal
        profile = $profileVal
        command_display = $CommandDisplay
        artifact_files = $ArtifactFiles
        artifact_bytes = $ArtifactBytes
        functional = $functional
        memory_peak_kb = $MemoryPeakKb
        memory_measurement = $MemoryMeasurement
        scan = $Scan
        verify = [ordered]@{ required = $false; exit_code = $null; ok = $null }
        compare = $null
        protect = $null
        harden = $null
        timing_method = $TimingMethod
        details = $Details
        evidence = $(if ($null -eq $Evidence) { [ordered]@{} } else { $Evidence })
        failures = @($Failures)
    }
}

function Add-MeasuredVariantOutcome {
    param(
        [System.Collections.ArrayList]$VariantResults,
        [System.Collections.ArrayList]$ScenarioFailures,
        $Variant
    )
    [void]$VariantResults.Add($Variant)
    if ($Variant.status -ne 'PASS') {
        foreach ($f in @($Variant.failures)) { [void]$ScenarioFailures.Add("$($Variant.name): $f") }
    }
}

function Invoke-FixtureSelfTest {
    param(
        [string]$RawDir,
        [string]$TestRelPath,
        [int]$ExpectedPass,
        [string]$EvidenceName = 'fixture-test.txt'
    )
    $res = Invoke-Capture -FilePath 'node' -Arguments @('--test', $TestRelPath) -WorkingDirectory $script:Root
    $text = $res.Output
    if ($text.Length -gt 0 -and -not $text.EndsWith("`n")) { $text += "`n" }
    Write-Utf8NoBom -Path (Join-Path $RawDir $EvidenceName) -Text (Scrub-Text $text)
    $passed = Get-TestPassCount -Text $res.Output
    $ok = ($res.ExitCode -eq 0 -and $null -ne $passed -and [int]$passed -eq $ExpectedPass)
    return [ordered]@{
        command = "node --test $TestRelPath"
        exit_code = [int]$res.ExitCode
        passed_tests = $passed
        expected_tests = $ExpectedPass
        passed = [bool]$ok
        evidence = $EvidenceName
    }
}

function Invoke-NormalizedFixtureSelfTest {
    param(
        [string]$RawDir,
        [string]$FixtureName,
        [int]$ExpectedPass,
        [string[]]$NormalizeRel = @(),
        [string[]]$CopyRepoRel = @(),
        [string]$EvidenceName = 'fixture-test.txt'
    )
    $tmpRoot = Join-Path $script:WorkDir ("fixture-selftest-" + $FixtureName)
    $destFixtures = Join-Path $tmpRoot 'fixtures'
    New-Item -ItemType Directory -Force -Path $destFixtures | Out-Null
    Copy-Item -LiteralPath (Join-Path $script:Root ("fixtures\" + $FixtureName)) -Destination (Join-Path $destFixtures $FixtureName) -Recurse -Force
    foreach ($rel in $CopyRepoRel) {
        $src = Join-Path $script:Root ($rel -replace '/', '\')
        $dst = Join-Path $tmpRoot ($rel -replace '/', '\')
        $parent = Split-Path -Parent $dst
        if ($parent) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
        Copy-Item -LiteralPath $src -Destination $dst -Recurse -Force
    }
    foreach ($rel in $NormalizeRel) {
        $p = Join-Path (Join-Path $destFixtures $FixtureName) ($rel -replace '/', '\')
        $bytes = [System.IO.File]::ReadAllBytes($p)
        $out = New-Object System.Collections.Generic.List[byte]
        for ($bi = 0; $bi -lt $bytes.Length; $bi++) {
            if ($bytes[$bi] -eq 13 -and ($bi + 1) -lt $bytes.Length -and $bytes[$bi + 1] -eq 10) { continue }
            $out.Add($bytes[$bi])
        }
        [System.IO.File]::WriteAllBytes($p, $out.ToArray())
    }
    $testRel = "fixtures/$FixtureName/test-fixture.mjs"
    $res = Invoke-Capture -FilePath 'node' -Arguments @('--test', $testRel) -WorkingDirectory $tmpRoot
    $text = $res.Output
    if ($text.Length -gt 0 -and -not $text.EndsWith("`n")) { $text += "`n" }
    Write-Utf8NoBom -Path (Join-Path $RawDir $EvidenceName) -Text (Scrub-Text $text)
    $passed = Get-TestPassCount -Text $res.Output
    $ok = ($res.ExitCode -eq 0 -and $null -ne $passed -and [int]$passed -eq $ExpectedPass)
    return [ordered]@{
        command = "node --test $testRel"
        execution = 'temp copy of fixture with LF-normalized text fixture files (Windows autocrlf worktree)'
        exit_code = [int]$res.ExitCode
        passed_tests = $passed
        expected_tests = $ExpectedPass
        passed = [bool]$ok
        evidence = $EvidenceName
    }
}

function Invoke-Il2CppFixtureSelfTest {
    param(
        [string]$RawDir,
        [int]$ExpectedPass = 5,
        [string]$EvidenceName = 'fixture-test.txt'
    )
    # Only the small il2cpp fixture subtree is copied (the full unity-demo fixture
    # contains large local Library/Builds output). Text fixture files are LF-normalized
    # in the temp copy so byte-comparison tests match the deterministic builder on a
    # Windows autocrlf worktree; binary global-metadata.dat files are left untouched
    # (text placeholder .dat files such as mscorlib.dll-resources.dat are normalized).
    $tmpRoot = Join-Path $script:WorkDir 'fixture-selftest-unity-il2cpp'
    $destFixture = Join-Path $tmpRoot 'fixtures\unity-demo\il2cpp'
    $destParent = Split-Path -Parent $destFixture
    New-Item -ItemType Directory -Force -Path $destParent | Out-Null
    Copy-Item -LiteralPath (Join-Path $script:Root 'fixtures\unity-demo\il2cpp') -Destination $destFixture -Recurse -Force
    $destIntegParent = Join-Path $tmpRoot 'integrations'
    New-Item -ItemType Directory -Force -Path $destIntegParent | Out-Null
    Copy-Item -LiteralPath (Join-Path $script:Root 'integrations\unity') -Destination (Join-Path $destIntegParent 'unity') -Recurse -Force
    foreach ($file in @(Get-ChildItem -LiteralPath $destFixture -Recurse -File)) {
        if ($file.Name -eq 'global-metadata.dat') { continue }
        $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
        $out = New-Object System.Collections.Generic.List[byte]
        for ($bi = 0; $bi -lt $bytes.Length; $bi++) {
            if ($bytes[$bi] -eq 13 -and ($bi + 1) -lt $bytes.Length -and $bytes[$bi + 1] -eq 10) { continue }
            $out.Add($bytes[$bi])
        }
        [System.IO.File]::WriteAllBytes($file.FullName, $out.ToArray())
    }
    $testRel = 'fixtures/unity-demo/il2cpp/test-fixture.mjs'
    $res = Invoke-Capture -FilePath 'node' -Arguments @('--test', $testRel) -WorkingDirectory $tmpRoot
    $text = $res.Output
    if ($text.Length -gt 0 -and -not $text.EndsWith("`n")) { $text += "`n" }
    Write-Utf8NoBom -Path (Join-Path $RawDir $EvidenceName) -Text (Scrub-Text $text)
    $passed = Get-TestPassCount -Text $res.Output
    $ok = ($res.ExitCode -eq 0 -and $null -ne $passed -and [int]$passed -eq $ExpectedPass)
    return [ordered]@{
        command = "node --test $testRel"
        execution = 'temp copy of fixtures/unity-demo/il2cpp with LF-normalized text fixture files and integrations/unity (binary global-metadata.dat untouched)'
        exit_code = [int]$res.ExitCode
        passed_tests = $passed
        expected_tests = $ExpectedPass
        passed = [bool]$ok
        evidence = $EvidenceName
    }
}

function Invoke-UnityAssetBundleFixtureSelfTest {
    param(
        [string]$RawDir,
        [int]$ExpectedPass = 7,
        [string]$EvidenceName = 'fixture-test.txt'
    )
    # Only fixtures/unity-demo/assetbundles and integrations/unity are copied (the full
    # unity-demo tree contains large local Library/Builds output). Only .mjs text files
    # are LF-normalized in the temp copy so the deterministic builder byte-comparison
    # matches on a Windows autocrlf worktree; committed .bundle binaries stay byte-exact.
    $tmpRoot = Join-Path $script:WorkDir 'fixture-selftest-unity-assetbundle'
    $destFixture = Join-Path $tmpRoot 'fixtures\unity-demo\assetbundles'
    $destFixtureParent = Split-Path -Parent $destFixture
    New-Item -ItemType Directory -Force -Path $destFixtureParent | Out-Null
    Copy-Item -LiteralPath (Join-Path $script:Root 'fixtures\unity-demo\assetbundles') -Destination $destFixture -Recurse -Force
    $destIntegParent = Join-Path $tmpRoot 'integrations'
    New-Item -ItemType Directory -Force -Path $destIntegParent | Out-Null
    Copy-Item -LiteralPath (Join-Path $script:Root 'integrations\unity') -Destination (Join-Path $destIntegParent 'unity') -Recurse -Force
    foreach ($file in @(Get-ChildItem -LiteralPath $tmpRoot -Recurse -File)) {
        if ($file.Extension -ne '.mjs') { continue }
        $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
        $out = New-Object System.Collections.Generic.List[byte]
        for ($bi = 0; $bi -lt $bytes.Length; $bi++) {
            if ($bytes[$bi] -eq 13 -and ($bi + 1) -lt $bytes.Length -and $bytes[$bi + 1] -eq 10) { continue }
            $out.Add($bytes[$bi])
        }
        [System.IO.File]::WriteAllBytes($file.FullName, $out.ToArray())
    }
    $testRel = 'fixtures/unity-demo/assetbundles/test-fixture.mjs'
    $res = Invoke-Capture -FilePath 'node' -Arguments @('--test', $testRel) -WorkingDirectory $tmpRoot
    $text = $res.Output
    if ($text.Length -gt 0 -and -not $text.EndsWith("`n")) { $text += "`n" }
    Write-Utf8NoBom -Path (Join-Path $RawDir $EvidenceName) -Text (Scrub-Text $text)
    $passed = Get-TestPassCount -Text $res.Output
    $ok = ($res.ExitCode -eq 0 -and $null -ne $passed -and [int]$passed -eq $ExpectedPass)
    return [ordered]@{
        command = "node --test $testRel"
        execution = 'temp copy of fixtures/unity-demo/assetbundles and integrations/unity with LF-normalized .mjs files (committed .bundle binaries byte-exact)'
        exit_code = [int]$res.ExitCode
        passed_tests = $passed
        expected_tests = $ExpectedPass
        passed = [bool]$ok
        evidence = $EvidenceName
    }
}

function Invoke-ScriptFixtureSelfTest {
    param(
        [string]$RawDir,
        [string]$FixtureName,
        [int]$ExpectedPass,
        [string]$TestRelPath,
        [string]$EnsureEnvBuilderRel = '',
        [string]$EvidenceName = 'fixture-test.txt'
    )
    # Runs a standalone fixture self-test script (not node:test) from a temp copy of
    # fixtures/<FixtureName>. All copied fixture files are text-only and LF-normalized
    # so byte/content assertions match the deterministic builders on Windows autocrlf
    # worktrees without modifying repository fixtures.
    $tmpRoot = Join-Path $script:WorkDir ("fixture-selftest-" + $FixtureName)
    $destFixtures = Join-Path $tmpRoot 'fixtures'
    New-Item -ItemType Directory -Force -Path $destFixtures | Out-Null
    Copy-Item -LiteralPath (Join-Path $script:Root ("fixtures\" + $FixtureName)) -Destination (Join-Path $destFixtures $FixtureName) -Recurse -Force
    if ($EnsureEnvBuilderRel) {
        $envPath = Join-Path (Join-Path $destFixtures $FixtureName) 'release\.env'
        if (-not (Test-Path -LiteralPath $envPath)) {
            $envParent = Split-Path -Parent $envPath
            if ($envParent) { New-Item -ItemType Directory -Force -Path $envParent | Out-Null }
            [void](Invoke-Capture -FilePath 'node' -Arguments @($EnsureEnvBuilderRel) -WorkingDirectory $tmpRoot)
        }
    }
    foreach ($file in @(Get-ChildItem -LiteralPath (Join-Path $destFixtures $FixtureName) -Recurse -File -Force)) {
        $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
        $out = New-Object System.Collections.Generic.List[byte]
        for ($bi = 0; $bi -lt $bytes.Length; $bi++) {
            if ($bytes[$bi] -eq 13 -and ($bi + 1) -lt $bytes.Length -and $bytes[$bi + 1] -eq 10) { continue }
            $out.Add($bytes[$bi])
        }
        [System.IO.File]::WriteAllBytes($file.FullName, $out.ToArray())
    }
    $res = Invoke-Capture -FilePath 'node' -Arguments @($TestRelPath) -WorkingDirectory $tmpRoot
    $text = $res.Output
    if ($text.Length -gt 0 -and -not $text.EndsWith("`n")) { $text += "`n" }
    Write-Utf8NoBom -Path (Join-Path $RawDir $EvidenceName) -Text (Scrub-Text $text)
    $passed = $null
    $total = $null
    if ($res.Output -match 'self-test: (\d+)/(\d+) checks passed') {
        $passed = [int]$Matches[1]
        $total = [int]$Matches[2]
    }
    $ok = ($res.ExitCode -eq 0 -and $null -ne $passed -and $passed -eq $ExpectedPass -and $total -eq $ExpectedPass)
    return [ordered]@{
        command = "node $TestRelPath"
        execution = 'temp copy of fixture with LF-normalized text fixture files'
        exit_code = [int]$res.ExitCode
        passed_tests = $passed
        expected_tests = $ExpectedPass
        passed = [bool]$ok
        evidence = $EvidenceName
    }
}

function Ensure-ControlScript {
    $path = Join-Path $script:WorkDir 'make-controls.mjs'
    if (-not (Test-Path -LiteralPath $path)) {
        $content = @'
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const [mode, builderRel, outPath] = process.argv.slice(2);
const mod = await import(pathToFileURL(path.resolve(builderRel)).href);

if (mode === 'android-clean') {
  const manifest = Buffer.from(
    '<?xml version="1.0" encoding="utf-8"?>\n' +
      '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.clean">' +
      '<application android:label="Clean">' +
      '<activity android:name=".MainActivity" android:exported="false" />' +
      '</application></manifest>\n',
    'utf8'
  );
  const apk = mod.buildZipBuffer([
    { name: 'AndroidManifest.xml', data: manifest, compress: true },
    { name: 'classes.dex', data: mod.buildStrippedDex(), compress: false }
  ]);
  writeFileSync(outPath, apk);
} else if (mode === 'unreal-encrypted') {
  const { utoc, ucas } = mod.buildIostorePair({ version: 10, encrypted: true, encryptionMethod: 1 });
  writeFileSync(outPath, utoc);
  writeFileSync(outPath.replace(/\.utoc$/, '.ucas'), ucas);
} else if (mode === 'unreal-corrupt') {
  writeFileSync(outPath, Buffer.alloc(32, 0));
} else if (mode === 'web-clean') {
  const assetsDir = path.join(outPath, 'assets');
  mkdirSync(assetsDir, { recursive: true });
  const indexHtml = [
    '<!doctype html>',
    '<html lang="en"><head><meta charset="utf-8">',
    '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\' https://cdn.example.invalid">',
    '<script src="https://cdn.example.invalid/lib.js" integrity="sha384-abc123" crossorigin="anonymous"></script>',
    '</head><body>',
    '<script src="assets/app.clean.js"></script>',
    '</body></html>',
    ''
  ].join('\n');
  const cleanBundle = [
    'async function loadQuote(seats) {',
    '  const response = await fetch("/api/quote?seats=" + encodeURIComponent(seats));',
    '  return response.json();',
    '}',
    'function renderQuote(quote) {',
    '  const priceCents = quote.priceCents;',
    '  const entitlement = quote.entitlement;',
    '  const licenseKey = quote.licenseKey;',
    '  return { priceCents, entitlement, licenseKey };',
    '}',
    ''
  ].join('\n');
  writeFileSync(path.join(outPath, 'index.html'), indexHtml, 'utf8');
  writeFileSync(path.join(assetsDir, 'app.clean.js'), cleanBundle, 'utf8');
} else {
  throw new Error('unknown control mode: ' + mode);
}
'@
        Write-Utf8NoBom -Path $path -Text ($content + "`n")
    }
    return $path
}

function Invoke-AdapterVariant {
    param(
        [string]$RawDir,
        [string]$Name,
        [string]$Role,
        [string]$TargetPath,
        [string]$ArtifactDir,
        [string]$AdapterScript,
        [string]$AdapterLabel,
        [string]$DisplayCommand,
        [int]$ExpectedGateExit,
        [int]$ExpectedFindingsTotal,
        $ExpectedByRule,
        [int]$Runs
    )
    $script:UsedTools.node = $true
    $failures = New-Object System.Collections.ArrayList
    $checks = New-Object System.Collections.ArrayList
    $adapterAbs = Join-Path $script:Root ($AdapterScript -replace '/', '\')
    $gateReportPath = Join-Path $RawDir ("adapter-$Name.json")
    $gateRes = Invoke-Capture -FilePath 'node' -Arguments @($adapterAbs, $TargetPath, '--json', $gateReportPath, '--fail-on', 'high') -WorkingDirectory $script:Root
    $gateOut = $gateRes.Output
    if ($gateOut.Length -gt 0 -and -not $gateOut.EndsWith("`n")) { $gateOut += "`n" }
    Write-Utf8NoBom -Path (Join-Path $RawDir ("adapter-output-$Name.txt")) -Text (Scrub-Text $gateOut)
    $gateExit = [int]$gateRes.ExitCode

    $benchPath = Join-Path $RawDir ("benchmark-$Name.json")
    $benchReportPath = Join-Path $script:WorkDir ("bench-report-$Name.json")
    if (Test-Path -LiteralPath $benchReportPath) { Remove-Item -LiteralPath $benchReportPath -Force -ErrorAction SilentlyContinue }
    $cmdArgv = @('node', $adapterAbs, $TargetPath, '--json', $benchReportPath, '--fail-on', 'none')
    $cmdStr = ConvertTo-BenchmarkCommand -Argv $cmdArgv
    $benchOk = $false
    $artifactFiles = 0
    $artifactBytes = [int64]0
    $runsTotal = 0
    $passedRuns = 0
    $failedRuns = 0
    $rawMs = @()
    $memoryPeakKb = $null
    $memoryMeasurement = 'NOT MEASURED'
    try {
        $benchRes = Invoke-Nrea -Arguments @(
            'benchmark', $ArtifactDir, '--command', $cmdStr, '--runs', "$Runs", '--json', $benchPath
        ) -AllowedExitCodes @(0, 1)
        if (-not (Test-Path -LiteralPath $benchPath)) { throw 'benchmark JSON was not written' }
        $b = (Read-Utf8 $benchPath) | ConvertFrom-Json
        $artifactFiles = [int]$b.artifact_files
        $artifactBytes = [int64]$b.artifact_bytes
        if ($null -eq $b.functional) {
            [void]$failures.Add('benchmark JSON has no functional result although a command was provided')
        } else {
            $bf = $b.functional
            $runsTotal = [int]$bf.runs
            $passedRuns = [int]$bf.passed
            $failedRuns = [int]$bf.failed
            $rawMs = @($bf.raw_run_ms | ForEach-Object { [int64]$_ })
            if ($runsTotal -ne $Runs -or $passedRuns -ne $Runs -or $failedRuns -ne 0) {
                [void]$failures.Add("benchmark functional runs failed: passed=$passedRuns/$runsTotal failed=$failedRuns expected=$Runs")
            }
            if ([int]$benchRes.ExitCode -ne 0 -and $failedRuns -eq 0) {
                [void]$failures.Add("nrea benchmark exited with code $($benchRes.ExitCode) despite zero failed runs")
            }
        }
        if ($null -ne $b.memory_peak_kb) {
            $memoryPeakKb = [int64]$b.memory_peak_kb
            $memoryMeasurement = [string]$b.memory_measurement
        }
        $benchOk = $true
    } catch {
        [void]$failures.Add('benchmark failed: ' + (Scrub-Text (Limit-Text $_.Exception.Message 300)))
        $stats = Get-DirFileStats -Path $ArtifactDir
        $artifactFiles = [int]$stats.files
        $artifactBytes = [int64]$stats.bytes
    }

    $gateData = $null
    if (Test-Path -LiteralPath $gateReportPath) {
        try { $gateData = Get-ScanData -Path $gateReportPath -FallbackBytes $artifactBytes }
        catch { [void]$failures.Add('gate report JSON could not be parsed: ' + (Scrub-Text (Limit-Text $_.Exception.Message 200))) }
    } else {
        [void]$failures.Add("adapter gate report adapter-$Name.json was not written")
    }

    $benchData = $null
    if (Test-Path -LiteralPath $benchReportPath) {
        try { $benchData = Get-ScanData -Path $benchReportPath -FallbackBytes $artifactBytes }
        catch { [void]$failures.Add('benchmark adapter report JSON could not be parsed: ' + (Scrub-Text (Limit-Text $_.Exception.Message 200))) }
    } else {
        [void]$failures.Add('benchmark adapter report was not written')
    }

    $addCheck = {
        param([string]$CheckName, $Expected, $Actual, [bool]$Passed)
        [void]$checks.Add([ordered]@{ name = $CheckName; expected = $Expected; actual = $Actual; passed = [bool]$Passed })
        if (-not $Passed) { [void]$failures.Add("functional check failed: $CheckName (expected=$Expected actual=$Actual)") }
    }

    $gateExitPass = ($gateExit -eq $ExpectedGateExit)
    & $addCheck 'gate_exit' $ExpectedGateExit $gateExit $gateExitPass
    $gateTotal = $null
    if ($null -ne $gateData) { $gateTotal = $gateData.findings_total }
    & $addCheck 'gate_findings_total' $ExpectedFindingsTotal $gateTotal ($null -ne $gateData -and [int]$gateTotal -eq $ExpectedFindingsTotal)
    $gateRuleOk = ($null -ne $gateData -and (Compare-RuleCounts -Expected $ExpectedByRule -Actual $gateData.findings_by_rule))
    & $addCheck 'gate_findings_by_rule' ($ExpectedByRule | ConvertTo-Json -Compress -Depth 4) $(if ($null -ne $gateData) { $gateData.findings_by_rule | ConvertTo-Json -Compress -Depth 4 } else { $null }) $gateRuleOk
    $benchRunsOk = ($benchOk -and $runsTotal -eq $Runs -and $passedRuns -eq $Runs -and $failedRuns -eq 0)
    & $addCheck 'benchmark_runs_passed' "$Runs/$Runs" "$passedRuns/$runsTotal" $benchRunsOk
    $benchTotal = $null
    if ($null -ne $benchData) { $benchTotal = $benchData.findings_total }
    & $addCheck 'benchmark_report_findings_total' $ExpectedFindingsTotal $benchTotal ($null -ne $benchData -and [int]$benchTotal -eq $ExpectedFindingsTotal)
    $benchRuleOk = ($null -ne $benchData -and (Compare-RuleCounts -Expected $ExpectedByRule -Actual $benchData.findings_by_rule))
    & $addCheck 'benchmark_report_findings_by_rule' ($ExpectedByRule | ConvertTo-Json -Compress -Depth 4) $(if ($null -ne $benchData) { $benchData.findings_by_rule | ConvertTo-Json -Compress -Depth 4 } else { $null }) $benchRuleOk

    $passedChecks = 0
    foreach ($c in $checks) { if ($c.passed) { $passedChecks += 1 } }
    $selfTestPassed = ($passedChecks -eq $checks.Count)
    $scanObj = $null
    if ($null -ne $gateData) {
        $scanObj = [ordered]@{
            exit_code = $gateExit
            files_scanned = $gateData.files_scanned
            total_bytes = $gateData.total_bytes
            findings_total = $gateData.findings_total
            findings_by_severity = $gateData.findings_by_severity
            findings_by_rule = $gateData.findings_by_rule
            target_kind = $gateData.target_kind
            adapter_tool = $gateData.adapter_tool
            adapter_version = $gateData.adapter_version
            gate_fail_on = 'high'
        }
        if ($gateData.adapter_version) { $script:AdapterVersions[$AdapterLabel] = [string]$gateData.adapter_version }
    }

    $functionalLines = New-Object System.Collections.ArrayList
    [void]$functionalLines.Add("adapter functional checks (MEASURED, gate --fail-on high):")
    foreach ($c in $checks) {
        [void]$functionalLines.Add(("  {0}: expected={1} actual={2} {3}" -f $c.name, $c.expected, $c.actual, $(if ($c.passed) { 'PASS' } else { 'FAIL' })))
    }
    [void]$functionalLines.Add("  benchmark runs: passed=$passedRuns/$runsTotal failed=$failedRuns; timing from nrea benchmark (wall-clock ms, peak working set sampled every 5 ms)")
    Write-Utf8NoBom -Path (Join-Path $RawDir ("functional-$Name.txt")) -Text ((@($functionalLines) -join "`n") + "`n")

    $details = [ordered]@{
        adapter_label = $AdapterLabel
        adapter_tool = $(if ($null -ne $gateData) { $gateData.adapter_tool } else { $null })
        adapter_version = $(if ($null -ne $gateData) { $gateData.adapter_version } else { $null })
        target_kind = $(if ($null -ne $gateData) { $gateData.target_kind } else { $null })
        gate_fail_on = 'high'
        expected_gate_exit = $ExpectedGateExit
        gate_exit = $gateExit
        expected_findings_total = $ExpectedFindingsTotal
        expected_findings_by_rule = $ExpectedByRule
        benchmark_report_findings_total = $benchTotal
        benchmark_report_findings_by_rule = $(if ($null -ne $benchData) { $benchData.findings_by_rule } else { $null })
        checks = @($checks)
        timing_method = 'nrea benchmark --command: wall-clock ms per adapter run; peak working set sampled every 5 ms'
    }
    $evidence = [ordered]@{
        adapter_report = "adapter-$Name.json"
        adapter_output = "adapter-output-$Name.txt"
        benchmark = "benchmark-$Name.json"
        functional = "functional-$Name.txt"
    }
    return New-MeasuredVariant -Name $Name -Role $Role -ArtifactFiles $artifactFiles -ArtifactBytes $artifactBytes `
        -SelfTestExitCode $gateExit -SelfTestChecks $passedChecks -ExpectedChecks $checks.Count -SelfTestPassed $selfTestPassed `
        -RawRunMs $rawMs -PassedRuns $passedRuns -FailedRuns $failedRuns -Scan $scanObj -Details $details -Evidence $evidence `
        -Failures @($failures) -CommandDisplay $DisplayCommand -Adapter $AdapterLabel -TimingMethod 'nrea benchmark --command (wall-clock + 5 ms working-set sampling)' `
        -MemoryMeasurement $memoryMeasurement -MemoryPeakKb $memoryPeakKb
}

function Add-AdapterVariantOutcome {
    param(
        [System.Collections.ArrayList]$VariantResults,
        [System.Collections.ArrayList]$ScenarioFailures,
        [string]$RawDir,
        $Spec
    )
    $specName = [string]$Spec.Name
    try {
        $res = Invoke-AdapterVariant @Spec
        Add-MeasuredVariantOutcome -VariantResults $VariantResults -ScenarioFailures $ScenarioFailures -Variant $res
    } catch {
        $msg = Scrub-Text (Limit-Text $_.Exception.Message 400)
        Add-FailedVariantOutcome -VariantResults $VariantResults -ScenarioFailures $ScenarioFailures -RawDir $RawDir `
            -Name $specName -Role ([string]$Spec.Role) -Message $msg -Adapter ([string]$Spec.AdapterLabel) -ExpectedChecks 6
    }
}

function Complete-TimedVariant {
    param(
        [string]$RawDir,
        [string]$Name,
        [string]$Role,
        [int64[]]$RawMs,
        [int]$PassedRuns,
        [int]$ExpectedChecks,
        [string[]]$CheckNames,
        [bool[]]$CheckPass,
        [System.Collections.ArrayList]$Failures,
        [string]$ReportText,
        [string]$FunctionalText,
        $Details,
        [int64]$ArtifactBytes,
        [int]$ArtifactFiles = 1,
        [string]$CommandDisplay,
        [string]$TimingMethod,
        [string]$MemoryMeasurement
    )
    $checksArr = @()
    $passedChecks = 0
    for ($ci = 0; $ci -lt $CheckNames.Count; $ci++) {
        $ok = [bool]$CheckPass[$ci]
        if ($ok) { $passedChecks += 1 }
        $checksArr += [ordered]@{ name = $CheckNames[$ci]; passed = $ok }
    }
    if ($null -ne $Details) { $Details['checks'] = @($checksArr) }
    $evidence = [ordered]@{ functional = "functional-$Name.txt"; timings = "timings-$Name.json" }
    if ($ReportText) {
        Write-Utf8NoBom -Path (Join-Path $RawDir "report-$Name.json") -Text $ReportText
        $evidence['report'] = "report-$Name.json"
    }
    Write-Utf8NoBom -Path (Join-Path $RawDir "functional-$Name.txt") -Text (($FunctionalText.TrimEnd()) + "`n")
    $stats = Get-TimingStats -RawMs $RawMs
    $timingObj = [ordered]@{
        timing_method = $TimingMethod
        runs = $stats.runs
        raw_run_ms = @($stats.raw_run_ms)
        min_ms = $stats.min_ms
        median_ms = $stats.median_ms
        max_ms = $stats.max_ms
        passed_exit_code_runs = $PassedRuns
        checks = @($checksArr)
        details = $Details
    }
    Write-JsonFile -Path (Join-Path $RawDir "timings-$Name.json") -Object $timingObj
    $failedRuns = $stats.runs - $PassedRuns
    $selfTestPassed = ($passedChecks -eq $ExpectedChecks -and @($Failures).Count -eq 0)
    $exitCode = 1
    if ($PassedRuns -eq $stats.runs -and @($Failures).Count -eq 0) { $exitCode = 0 }
    return New-MeasuredVariant -Name $Name -Role $Role -ArtifactFiles $ArtifactFiles -ArtifactBytes $ArtifactBytes `
        -SelfTestExitCode $exitCode -SelfTestChecks $passedChecks -ExpectedChecks $ExpectedChecks `
        -SelfTestPassed $selfTestPassed -RawRunMs $RawMs -PassedRuns $PassedRuns -FailedRuns $failedRuns `
        -Scan $null -Details $Details -Evidence $evidence -Failures @($Failures) -CommandDisplay $CommandDisplay `
        -TimingMethod $TimingMethod -MemoryMeasurement $MemoryMeasurement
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

if ($isPartialRun) {
    # Partial -Scenario runs are non-destructive: keep other scenarios' raw evidence,
    # summary.json and the dashboard; only selected scenario directories are replaced.
    New-Item -ItemType Directory -Force -Path $rawRoot, $resultsDir | Out-Null
} else {
    if (Test-Path -LiteralPath $rawRoot) { Remove-Item -LiteralPath $rawRoot -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $rawRoot, $resultsDir | Out-Null
}

$script:WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ('nrea-regression-bench-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $script:WorkDir | Out-Null

$scenarioResults = New-Object System.Collections.ArrayList
$cleanupFailures = New-Object System.Collections.ArrayList

try {
    foreach ($scenarioName in $selected) {
        Write-Host "== scenario: $scenarioName =="
        $rawDir = Join-Path $rawRoot $scenarioName
        if ($isPartialRun -and (Test-Path -LiteralPath $rawDir)) { Remove-Item -LiteralPath $rawDir -Recurse -Force }
        New-Item -ItemType Directory -Force -Path $rawDir | Out-Null
        $variantResults = New-Object System.Collections.ArrayList
        $skippedVariants = New-Object System.Collections.ArrayList
        $scenarioFailures = New-Object System.Collections.ArrayList
        $commands = New-Object System.Collections.ArrayList

        $scenarioObj = [ordered]@{
            name = $scenarioName
            kind = 'fixture-protection'
            fixture = ''
            reference_variant = ''
            status = 'PASS'
            skip_reason = $null
            expected_checks = $null
            findings_before_total = $null
            fixture_self_test = $null
            details = $null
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

            'electron-fuses' {
                $scenarioObj.kind = 'adapter-scan'
                $scenarioObj.fixture = 'fixtures/electron-demo/resources'
                $scenarioObj.reference_variant = 'default-insecure'
                $scenarioObj.expected_checks = 6
                $electronDir = Join-Path $script:Root 'fixtures\electron-demo'
                $insecureSrc = Join-Path $electronDir 'resources\electron.exe'
                $hardenedSrc = Join-Path $electronDir 'resources\electron-hardened.exe'
                $fuseAdapter = Join-Path $script:Root 'integrations\electron\scan-fuses.mjs'
                $fixtureTest = Join-Path $electronDir 'test-fixture.mjs'
                $asarModule = Join-Path $script:Root 'tools\electron-asar\node_modules\@electron\asar\lib\asar.js'
                if (-not (Test-Path -LiteralPath $insecureSrc) -or -not (Test-Path -LiteralPath $hardenedSrc) -or -not (Test-Path -LiteralPath $fuseAdapter) -or -not (Test-Path -LiteralPath $fixtureTest)) {
                    $skipReason = 'fixtures/electron-demo fuse binaries/test or integrations/electron/scan-fuses.mjs missing'
                } elseif (-not $hasNode) {
                    $skipReason = 'node not found on PATH'
                } else {
                    $script:UsedTools.node = $true
                    $scenarioObj.notes = @('Synthetic plain-ASCII fuse fixture binaries (not real Electron executables); adapter scans are experimental; findings/exit codes are deterministic, timings are single-machine samples.')
                    $insecureStage = Join-Path $script:WorkDir 'electron-insecure'
                    $hardenedStage = Join-Path $script:WorkDir 'electron-hardened'
                    New-Item -ItemType Directory -Force -Path $insecureStage, $hardenedStage | Out-Null
                    Copy-Item -LiteralPath $insecureSrc -Destination (Join-Path $insecureStage 'electron.exe') -Force
                    Copy-Item -LiteralPath $hardenedSrc -Destination (Join-Path $hardenedStage 'electron-hardened.exe') -Force
                    if (Test-Path -LiteralPath $asarModule) {
                        $ft = Invoke-NormalizedFixtureSelfTest -RawDir $rawDir -FixtureName 'electron-demo' -ExpectedPass 7 -NormalizeRel @('resources/electron.exe', 'resources/electron-hardened.exe') -CopyRepoRel @('tools/electron-asar')
                        $scenarioObj.fixture_self_test = $ft
                        [void]$commands.Add('node --test fixtures/electron-demo/test-fixture.mjs  # run in temp copy with LF-normalized text fixtures')
                        if (-not $ft.passed) { [void]$scenarioFailures.Add("fixture self-test failed: exit=$($ft.exit_code) pass=$($ft.passed_tests)/$($ft.expected_tests)") }
                    } else {
                        $scenarioObj.fixture_self_test = [ordered]@{ command = 'node --test fixtures/electron-demo/test-fixture.mjs'; skipped = $true; reason = 'tools/electron-asar/node_modules/@electron/asar missing (fixture ASAR test skipped; fuse adapter has no dependency)' }
                    }
                    $insecureRules = [ordered]@{
                        'NREA-EFUSE-001' = 1; 'NREA-EFUSE-002' = 1; 'NREA-EFUSE-003' = 1; 'NREA-EFUSE-004' = 1
                        'NREA-EFUSE-005' = 1; 'NREA-EFUSE-006' = 1; 'NREA-EFUSE-007' = 1; 'NREA-EFUSE-008' = 1
                    }
                    [void]$commands.Add('node integrations/electron/scan-fuses.mjs <WORK>/electron-insecure/electron.exe --json adapter-default-insecure.json --fail-on high')
                    [void]$commands.Add("nrea benchmark <WORK>/electron-insecure --command `"node integrations/electron/scan-fuses.mjs <WORK>/electron-insecure/electron.exe --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-default-insecure.json")
                    Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        RawDir = $rawDir; Name = 'default-insecure'; Role = 'baseline'
                        TargetPath = (Join-Path $insecureStage 'electron.exe'); ArtifactDir = $insecureStage
                        AdapterScript = 'integrations/electron/scan-fuses.mjs'; AdapterLabel = 'electron-fuses'
                        DisplayCommand = 'node integrations/electron/scan-fuses.mjs <artifact>/electron.exe --fail-on none'
                        ExpectedGateExit = 1; ExpectedFindingsTotal = 8; ExpectedByRule = $insecureRules; Runs = $Runs
                    }
                    [void]$commands.Add('node integrations/electron/scan-fuses.mjs <WORK>/electron-hardened/electron-hardened.exe --json adapter-hardened.json --fail-on high')
                    [void]$commands.Add("nrea benchmark <WORK>/electron-hardened --command `"node integrations/electron/scan-fuses.mjs <WORK>/electron-hardened/electron-hardened.exe --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-hardened.json")
                    Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        RawDir = $rawDir; Name = 'hardened'; Role = 'hardened-fixture'
                        TargetPath = (Join-Path $hardenedStage 'electron-hardened.exe'); ArtifactDir = $hardenedStage
                        AdapterScript = 'integrations/electron/scan-fuses.mjs'; AdapterLabel = 'electron-fuses'
                        DisplayCommand = 'node integrations/electron/scan-fuses.mjs <artifact>/electron-hardened.exe --fail-on none'
                        ExpectedGateExit = 0; ExpectedFindingsTotal = 0; ExpectedByRule = @{}; Runs = $Runs
                    }
                }
            }

            'android-dex' {
                $scenarioObj.kind = 'adapter-scan'
                $scenarioObj.fixture = 'fixtures/android-demo/release/nrea-android-demo.apk'
                $scenarioObj.reference_variant = 'fixture-apk'
                $scenarioObj.expected_checks = 6
                $androidDir = Join-Path $script:Root 'fixtures\android-demo'
                $apkSrc = Join-Path $androidDir 'release\nrea-android-demo.apk'
                $apkBuilder = Join-Path $androidDir 'build-apk.mjs'
                $apkAdapter = Join-Path $script:Root 'integrations\android\scan-apk.mjs'
                $fixtureTest = Join-Path $androidDir 'test-fixture.mjs'
                if (-not (Test-Path -LiteralPath $apkSrc) -or -not (Test-Path -LiteralPath $apkBuilder) -or -not (Test-Path -LiteralPath $apkAdapter) -or -not (Test-Path -LiteralPath $fixtureTest)) {
                    $skipReason = 'fixtures/android-demo APK/builder/test or integrations/android/scan-apk.mjs missing'
                } elseif (-not $hasNode) {
                    $skipReason = 'node not found on PATH'
                } else {
                    $script:UsedTools.node = $true
                    $scenarioObj.notes = @('Fixture APK contains a debug classes.dex (including the NREA-DEX-005 Kotlin metadata marker advisory) and a stripped classes2.dex; the clean control APK is generated in temp from the fixture builder exports (clean plain-XML manifest + stripped DEX). Adapter scans are experimental and metadata-only.')
                    $apkStage = Join-Path $script:WorkDir 'android-fixture'
                    $apkInputDir = Join-Path $apkStage 'input'
                    $ctrlStage = Join-Path $script:WorkDir 'android-control'
                    New-Item -ItemType Directory -Force -Path $apkInputDir, $ctrlStage | Out-Null
                    # Staged under input/ so the fixture filename (nrea- prefix) is not treated as an NREA root metadata file by nrea benchmark.
                    Copy-Item -LiteralPath $apkSrc -Destination (Join-Path $apkInputDir 'nrea-android-demo.apk') -Force
                    $ft = Invoke-FixtureSelfTest -RawDir $rawDir -TestRelPath 'fixtures/android-demo/test-fixture.mjs' -ExpectedPass 8
                    $scenarioObj.fixture_self_test = $ft
                    [void]$commands.Add('node --test fixtures/android-demo/test-fixture.mjs')
                    if (-not $ft.passed) { [void]$scenarioFailures.Add("fixture self-test failed: exit=$($ft.exit_code) pass=$($ft.passed_tests)/$($ft.expected_tests)") }
                    $controlScript = Ensure-ControlScript
                    $ctrlPath = Join-Path $ctrlStage 'clean-control.apk'
                    $ctrlRes = Invoke-Capture -FilePath 'node' -Arguments @($controlScript, 'android-clean', 'fixtures/android-demo/build-apk.mjs', $ctrlPath) -WorkingDirectory $script:Root
                    [void]$commands.Add('node <WORK>/make-controls.mjs android-clean fixtures/android-demo/build-apk.mjs <WORK>/android-control/clean-control.apk')
                    $apkRules = [ordered]@{
                        'NREA-APK-017' = 1; 'NREA-APK-008' = 1; 'NREA-APK-013' = 1; 'NREA-APK-014' = 1; 'NREA-APK-015' = 1
                        'NREA-APK-005' = 1; 'NREA-APK-010' = 3; 'NREA-APK-004' = 1; 'NREA-APK-007' = 1; 'NREA-APK-006' = 1
                        'NREA-APK-001' = 1; 'NREA-APK-002' = 1; 'NREA-DEX-001' = 1; 'NREA-DEX-002' = 1; 'NREA-DEX-003' = 1
                        'NREA-DEX-005' = 1; 'NREA-APK-003' = 1
                    }
                    [void]$commands.Add('node integrations/android/scan-apk.mjs <WORK>/android-fixture/input/nrea-android-demo.apk --json adapter-fixture-apk.json --fail-on high')
                    [void]$commands.Add("nrea benchmark <WORK>/android-fixture --command `"node integrations/android/scan-apk.mjs <WORK>/android-fixture/input/nrea-android-demo.apk --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-fixture-apk.json")
                    Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        RawDir = $rawDir; Name = 'fixture-apk'; Role = 'baseline'
                        TargetPath = (Join-Path $apkInputDir 'nrea-android-demo.apk'); ArtifactDir = $apkStage
                        AdapterScript = 'integrations/android/scan-apk.mjs'; AdapterLabel = 'android-apk'
                        DisplayCommand = 'node integrations/android/scan-apk.mjs <artifact>/input/nrea-android-demo.apk --fail-on none'
                        ExpectedGateExit = 1; ExpectedFindingsTotal = 19; ExpectedByRule = $apkRules; Runs = $Runs
                    }
                    if ($ctrlRes.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $ctrlPath)) {
                        $msg = 'synthetic clean control APK generation failed: node <WORK>/make-controls.mjs android-clean exited with code ' + $ctrlRes.ExitCode
                        [void]$scenarioFailures.Add($msg)
                        Add-FailedVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Name 'stripped-control' -Role 'clean-control' -Message $msg -Adapter 'android-apk' -ExpectedChecks 6
                    } else {
                        [void]$commands.Add('node integrations/android/scan-apk.mjs <WORK>/android-control/clean-control.apk --json adapter-stripped-control.json --fail-on high')
                        [void]$commands.Add("nrea benchmark <WORK>/android-control --command `"node integrations/android/scan-apk.mjs <WORK>/android-control/clean-control.apk --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-stripped-control.json")
                        Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                            RawDir = $rawDir; Name = 'stripped-control'; Role = 'clean-control'
                            TargetPath = $ctrlPath; ArtifactDir = $ctrlStage
                            AdapterScript = 'integrations/android/scan-apk.mjs'; AdapterLabel = 'android-apk'
                            DisplayCommand = 'node integrations/android/scan-apk.mjs <artifact>/clean-control.apk --fail-on none'
                            ExpectedGateExit = 0; ExpectedFindingsTotal = 0; ExpectedByRule = @{}; Runs = $Runs
                        }
                    }
                }
            }

            'unreal-iostore' {
                $scenarioObj.kind = 'adapter-scan'
                $scenarioObj.fixture = 'fixtures/unreal-demo/release/Game/Content/Paks/Game-Windows.utoc'
                $scenarioObj.reference_variant = 'fixture-unencrypted'
                $scenarioObj.expected_checks = 6
                $unrealDir = Join-Path $script:Root 'fixtures\unreal-demo'
                $utocSrc = Join-Path $unrealDir 'release\Game\Content\Paks\Game-Windows.utoc'
                $ucasSrc = Join-Path $unrealDir 'release\Game\Content\Paks\Game-Windows.ucas'
                $pakBuilder = Join-Path $unrealDir 'build-pak.mjs'
                $unrealAdapter = Join-Path $script:Root 'integrations\unreal\scan-unreal.mjs'
                $fixtureTest = Join-Path $unrealDir 'test-fixture.mjs'
                if (-not (Test-Path -LiteralPath $utocSrc) -or -not (Test-Path -LiteralPath $ucasSrc) -or -not (Test-Path -LiteralPath $pakBuilder) -or -not (Test-Path -LiteralPath $unrealAdapter) -or -not (Test-Path -LiteralPath $fixtureTest)) {
                    $skipReason = 'fixtures/unreal-demo IoStore files/builder/test or integrations/unreal/scan-unreal.mjs missing'
                } elseif (-not $hasNode) {
                    $skipReason = 'node not found on PATH'
                } else {
                    $script:UsedTools.node = $true
                    $scenarioObj.notes = @('Unreal IoStore fixture .utoc/.ucas is synthetic and unencrypted; encrypted (v10, AES flag) and corrupt (32 zero bytes) controls are generated in temp from the fixture builder. Adapter reads only the bounded .utoc header; no chunk data is decrypted or extracted.')
                    $fixtureStage = Join-Path $script:WorkDir 'unreal-fixture'
                    $encryptedStage = Join-Path $script:WorkDir 'unreal-encrypted'
                    $corruptStage = Join-Path $script:WorkDir 'unreal-corrupt'
                    New-Item -ItemType Directory -Force -Path $fixtureStage, $encryptedStage, $corruptStage | Out-Null
                    Copy-Item -LiteralPath $utocSrc -Destination (Join-Path $fixtureStage 'Game-Windows.utoc') -Force
                    Copy-Item -LiteralPath $ucasSrc -Destination (Join-Path $fixtureStage 'Game-Windows.ucas') -Force
                    $ft = Invoke-NormalizedFixtureSelfTest -RawDir $rawDir -FixtureName 'unreal-demo' -ExpectedPass 7 -NormalizeRel @('release/Game/Content/Paks/Game-Windows.ucas') -CopyRepoRel @('integrations/unreal')
                    $scenarioObj.fixture_self_test = $ft
                    [void]$commands.Add('node --test fixtures/unreal-demo/test-fixture.mjs  # run in temp copy with LF-normalized text fixtures')
                    if (-not $ft.passed) { [void]$scenarioFailures.Add("fixture self-test failed: exit=$($ft.exit_code) pass=$($ft.passed_tests)/$($ft.expected_tests)") }
                    $controlScript = Ensure-ControlScript
                    $encUtoc = Join-Path $encryptedStage 'encrypted-control.utoc'
                    $encRes = Invoke-Capture -FilePath 'node' -Arguments @($controlScript, 'unreal-encrypted', 'fixtures/unreal-demo/build-pak.mjs', $encUtoc) -WorkingDirectory $script:Root
                    [void]$commands.Add('node <WORK>/make-controls.mjs unreal-encrypted fixtures/unreal-demo/build-pak.mjs <WORK>/unreal-encrypted/encrypted-control.utoc')
                    $corruptUtoc = Join-Path $corruptStage 'corrupt.utoc'
                    $corruptRes = Invoke-Capture -FilePath 'node' -Arguments @($controlScript, 'unreal-corrupt', 'fixtures/unreal-demo/build-pak.mjs', $corruptUtoc) -WorkingDirectory $script:Root
                    [void]$commands.Add('node <WORK>/make-controls.mjs unreal-corrupt fixtures/unreal-demo/build-pak.mjs <WORK>/unreal-corrupt/corrupt.utoc')
                    $unencryptedRules = [ordered]@{ 'NREA-IOSTORE-001' = 1 }
                    [void]$commands.Add('node integrations/unreal/scan-unreal.mjs <WORK>/unreal-fixture/Game-Windows.utoc --json adapter-fixture-unencrypted.json --fail-on high')
                    [void]$commands.Add("nrea benchmark <WORK>/unreal-fixture --command `"node integrations/unreal/scan-unreal.mjs <WORK>/unreal-fixture/Game-Windows.utoc --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-fixture-unencrypted.json")
                    Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        RawDir = $rawDir; Name = 'fixture-unencrypted'; Role = 'baseline'
                        TargetPath = (Join-Path $fixtureStage 'Game-Windows.utoc'); ArtifactDir = $fixtureStage
                        AdapterScript = 'integrations/unreal/scan-unreal.mjs'; AdapterLabel = 'unreal-pak'
                        DisplayCommand = 'node integrations/unreal/scan-unreal.mjs <artifact>/Game-Windows.utoc --fail-on none'
                        ExpectedGateExit = 0; ExpectedFindingsTotal = 1; ExpectedByRule = $unencryptedRules; Runs = $Runs
                    }
                    if ($encRes.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $encUtoc)) {
                        $msg = 'synthetic encrypted IoStore control generation failed: node <WORK>/make-controls.mjs unreal-encrypted exited with code ' + $encRes.ExitCode
                        [void]$scenarioFailures.Add($msg)
                        Add-FailedVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Name 'encrypted-control' -Role 'encrypted-control' -Message $msg -Adapter 'unreal-pak' -ExpectedChecks 6
                    } else {
                        $encryptedRules = [ordered]@{ 'NREA-IOSTORE-002' = 1 }
                        [void]$commands.Add('node integrations/unreal/scan-unreal.mjs <WORK>/unreal-encrypted/encrypted-control.utoc --json adapter-encrypted-control.json --fail-on high')
                        [void]$commands.Add("nrea benchmark <WORK>/unreal-encrypted --command `"node integrations/unreal/scan-unreal.mjs <WORK>/unreal-encrypted/encrypted-control.utoc --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-encrypted-control.json")
                        Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                            RawDir = $rawDir; Name = 'encrypted-control'; Role = 'encrypted-control'
                            TargetPath = $encUtoc; ArtifactDir = $encryptedStage
                            AdapterScript = 'integrations/unreal/scan-unreal.mjs'; AdapterLabel = 'unreal-pak'
                            DisplayCommand = 'node integrations/unreal/scan-unreal.mjs <artifact>/encrypted-control.utoc --fail-on none'
                            ExpectedGateExit = 0; ExpectedFindingsTotal = 1; ExpectedByRule = $encryptedRules; Runs = $Runs
                        }
                    }
                    if ($corruptRes.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $corruptUtoc)) {
                        $msg = 'synthetic corrupt IoStore control generation failed: node <WORK>/make-controls.mjs unreal-corrupt exited with code ' + $corruptRes.ExitCode
                        [void]$scenarioFailures.Add($msg)
                        Add-FailedVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Name 'corrupt-control' -Role 'corrupt-control' -Message $msg -Adapter 'unreal-pak' -ExpectedChecks 6
                    } else {
                        $corruptRules = [ordered]@{ 'NREA-IOSTORE-003' = 1 }
                        [void]$commands.Add('node integrations/unreal/scan-unreal.mjs <WORK>/unreal-corrupt/corrupt.utoc --json adapter-corrupt-control.json --fail-on high')
                        [void]$commands.Add("nrea benchmark <WORK>/unreal-corrupt --command `"node integrations/unreal/scan-unreal.mjs <WORK>/unreal-corrupt/corrupt.utoc --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-corrupt-control.json")
                        Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                            RawDir = $rawDir; Name = 'corrupt-control'; Role = 'corrupt-control'
                            TargetPath = $corruptUtoc; ArtifactDir = $corruptStage
                            AdapterScript = 'integrations/unreal/scan-unreal.mjs'; AdapterLabel = 'unreal-pak'
                            DisplayCommand = 'node integrations/unreal/scan-unreal.mjs <artifact>/corrupt.utoc --fail-on none'
                            ExpectedGateExit = 1; ExpectedFindingsTotal = 1; ExpectedByRule = $corruptRules; Runs = $Runs
                        }
                    }
                }
            }

            'tauri-v2' {
                $scenarioObj.kind = 'adapter-scan'
                $scenarioObj.fixture = 'fixtures/tauri-demo'
                $scenarioObj.reference_variant = 'insecure'
                $scenarioObj.expected_checks = 6
                $tauriDir = Join-Path $script:Root 'fixtures\tauri-demo'
                $insecureSrc = Join-Path $tauriDir 'insecure'
                $hardenedSrc = Join-Path $tauriDir 'hardened'
                $tauriAdapter = Join-Path $script:Root 'integrations\tauri\scan-tauri.mjs'
                $fixtureTest = Join-Path $tauriDir 'test-fixture.mjs'
                if (-not (Test-Path -LiteralPath $insecureSrc) -or -not (Test-Path -LiteralPath $hardenedSrc) -or -not (Test-Path -LiteralPath $tauriAdapter) -or -not (Test-Path -LiteralPath $fixtureTest)) {
                    $skipReason = 'fixtures/tauri-demo insecure/hardened trees or test or integrations/tauri/scan-tauri.mjs missing'
                } elseif (-not $hasNode) {
                    $skipReason = 'node not found on PATH'
                } else {
                    $script:UsedTools.node = $true
                    $scenarioObj.notes = @('Synthetic Tauri v2 source/release fixture trees (not a real Tauri CLI build, binary, updater signature verification or runtime); adapter scans are experimental static heuristic config/exposure checks; findings/exit codes are deterministic, timings are single-machine samples.')
                    $insecureStage = Join-Path $script:WorkDir 'tauri-insecure'
                    $hardenedStage = Join-Path $script:WorkDir 'tauri-hardened'
                    New-Item -ItemType Directory -Force -Path $insecureStage, $hardenedStage | Out-Null
                    Copy-Item -Path (Join-Path $insecureSrc '*') -Destination $insecureStage -Recurse -Force
                    Copy-Item -Path (Join-Path $hardenedSrc '*') -Destination $hardenedStage -Recurse -Force
                    $ft = Invoke-FixtureSelfTest -RawDir $rawDir -TestRelPath 'fixtures/tauri-demo/test-fixture.mjs' -ExpectedPass 6
                    $scenarioObj.fixture_self_test = $ft
                    [void]$commands.Add('node --test fixtures/tauri-demo/test-fixture.mjs')
                    if (-not $ft.passed) { [void]$scenarioFailures.Add("fixture self-test failed: exit=$($ft.exit_code) pass=$($ft.passed_tests)/$($ft.expected_tests)") }
                    $insecureRules = [ordered]@{
                        'NREA-TAURI-001' = 1; 'NREA-TAURI-002' = 1; 'NREA-TAURI-006' = 1; 'NREA-TAURI-007' = 1
                        'NREA-TAURI-008' = 1; 'NREA-TAURI-009' = 1; 'NREA-TAURI-010' = 1; 'NREA-TAURI-011' = 1
                        'NREA-TAURI-012' = 1; 'NREA-TAURI-013' = 1; 'NREA-TAURI-014' = 1; 'NREA-TAURI-015' = 1
                        'NREA-TAURI-030' = 1; 'NREA-TAURI-031' = 1; 'NREA-TAURI-032' = 1; 'NREA-TAURI-033' = 1
                        'NREA-TAURI-034' = 1; 'NREA-TAURI-035' = 1; 'NREA-TAURI-040' = 1; 'NREA-TAURI-041' = 1
                        'NREA-TAURI-042' = 2; 'NREA-TAURI-043' = 2; 'NREA-TAURI-044' = 1; 'NREA-TAURI-045' = 2
                        'NREA-TAURI-046' = 1; 'NREA-TAURI-047' = 1; 'NREA-TAURI-049' = 1; 'NREA-TAURI-050' = 1
                        'NREA-TAURI-060' = 4
                    }
                    [void]$commands.Add('node integrations/tauri/scan-tauri.mjs <WORK>/tauri-insecure --json adapter-insecure.json --fail-on high')
                    [void]$commands.Add("nrea benchmark <WORK>/tauri-insecure --command `"node integrations/tauri/scan-tauri.mjs <WORK>/tauri-insecure --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-insecure.json")
                    Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        RawDir = $rawDir; Name = 'insecure'; Role = 'baseline'
                        TargetPath = $insecureStage; ArtifactDir = $insecureStage
                        AdapterScript = 'integrations/tauri/scan-tauri.mjs'; AdapterLabel = 'tauri-v2'
                        DisplayCommand = 'node integrations/tauri/scan-tauri.mjs <artifact> --fail-on none'
                        ExpectedGateExit = 1; ExpectedFindingsTotal = 35; ExpectedByRule = $insecureRules; Runs = $Runs
                    }
                    [void]$commands.Add('node integrations/tauri/scan-tauri.mjs <WORK>/tauri-hardened --json adapter-hardened.json --fail-on high')
                    [void]$commands.Add("nrea benchmark <WORK>/tauri-hardened --command `"node integrations/tauri/scan-tauri.mjs <WORK>/tauri-hardened --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-hardened.json")
                    Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        RawDir = $rawDir; Name = 'hardened'; Role = 'hardened-fixture'
                        TargetPath = $hardenedStage; ArtifactDir = $hardenedStage
                        AdapterScript = 'integrations/tauri/scan-tauri.mjs'; AdapterLabel = 'tauri-v2'
                        DisplayCommand = 'node integrations/tauri/scan-tauri.mjs <artifact> --fail-on none'
                        ExpectedGateExit = 0; ExpectedFindingsTotal = 0; ExpectedByRule = @{}; Runs = $Runs
                    }
                }
            }

            'unity-il2cpp' {
                $scenarioObj.kind = 'adapter-scan'
                $scenarioObj.fixture = 'fixtures/unity-demo/il2cpp'
                $scenarioObj.reference_variant = 'clean'
                $scenarioObj.expected_checks = 6
                $il2cppDir = Join-Path $script:Root 'fixtures\unity-demo\il2cpp'
                $cleanSrc = Join-Path $il2cppDir 'clean'
                $leakySrc = Join-Path $il2cppDir 'leaky'
                $il2cppBuilder = Join-Path $il2cppDir 'build-fixtures.mjs'
                $il2cppAdapter = Join-Path $script:Root 'integrations\unity\scan-il2cpp.mjs'
                $fixtureTest = Join-Path $il2cppDir 'test-fixture.mjs'
                if (-not (Test-Path -LiteralPath $cleanSrc) -or -not (Test-Path -LiteralPath $leakySrc) -or -not (Test-Path -LiteralPath $il2cppBuilder) -or -not (Test-Path -LiteralPath $il2cppAdapter) -or -not (Test-Path -LiteralPath $fixtureTest)) {
                    $skipReason = 'fixtures/unity-demo/il2cpp clean/leaky trees, builder, test or integrations/unity/scan-il2cpp.mjs missing'
                } elseif (-not $hasNode) {
                    $skipReason = 'node not found on PATH'
                } else {
                    $script:UsedTools.node = $true
                    $scenarioObj.notes = @('Synthetic Unity IL2CPP metadata/layout fixtures (tiny text placeholders plus synthetic global-metadata.dat v29/v31; no real Unity runtime, IL2CPP build or native binary). The corrupt-magic control is generated in temp via build-fixtures.mjs --emit-case corrupt-magic and must fail closed (NREA-IL2CPP-004, gate exit 1). Adapter scans are experimental and metadata-only.')
                    $cleanStage = Join-Path $script:WorkDir 'unity-il2cpp-clean'
                    $leakyStage = Join-Path $script:WorkDir 'unity-il2cpp-leaky'
                    $corruptStage = Join-Path $script:WorkDir 'unity-il2cpp-corrupt'
                    New-Item -ItemType Directory -Force -Path $cleanStage, $leakyStage, $corruptStage | Out-Null
                    Copy-Item -Path (Join-Path $cleanSrc '*') -Destination $cleanStage -Recurse -Force
                    Copy-Item -Path (Join-Path $leakySrc '*') -Destination $leakyStage -Recurse -Force
                    $ft = Invoke-Il2CppFixtureSelfTest -RawDir $rawDir -ExpectedPass 5
                    $scenarioObj.fixture_self_test = $ft
                    [void]$commands.Add('node --test fixtures/unity-demo/il2cpp/test-fixture.mjs  # run in temp copy with LF-normalized text fixtures')
                    if (-not $ft.passed) { [void]$scenarioFailures.Add("fixture self-test failed: exit=$($ft.exit_code) pass=$($ft.passed_tests)/$($ft.expected_tests)") }
                    $cleanRules = [ordered]@{ 'NREA-IL2CPP-001' = 1; 'NREA-IL2CPP-002' = 1; 'NREA-IL2CPP-003' = 1 }
                    [void]$commands.Add('node integrations/unity/scan-il2cpp.mjs <WORK>/unity-il2cpp-clean --json adapter-clean.json --fail-on high')
                    [void]$commands.Add("nrea benchmark <WORK>/unity-il2cpp-clean --command `"node integrations/unity/scan-il2cpp.mjs <WORK>/unity-il2cpp-clean --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-clean.json")
                    Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        RawDir = $rawDir; Name = 'clean'; Role = 'baseline'
                        TargetPath = $cleanStage; ArtifactDir = $cleanStage
                        AdapterScript = 'integrations/unity/scan-il2cpp.mjs'; AdapterLabel = 'unity-il2cpp'
                        DisplayCommand = 'node integrations/unity/scan-il2cpp.mjs <artifact> --fail-on none'
                        ExpectedGateExit = 0; ExpectedFindingsTotal = 3; ExpectedByRule = $cleanRules; Runs = $Runs
                    }
                    $leakyRules = [ordered]@{
                        'NREA-IL2CPP-001' = 1; 'NREA-IL2CPP-002' = 1; 'NREA-IL2CPP-003' = 1
                        'NREA-IL2CPP-005' = 1; 'NREA-IL2CPP-006' = 1
                    }
                    [void]$commands.Add('node integrations/unity/scan-il2cpp.mjs <WORK>/unity-il2cpp-leaky --json adapter-leaky.json --fail-on high')
                    [void]$commands.Add("nrea benchmark <WORK>/unity-il2cpp-leaky --command `"node integrations/unity/scan-il2cpp.mjs <WORK>/unity-il2cpp-leaky --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-leaky.json")
                    Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        RawDir = $rawDir; Name = 'leaky'; Role = 'exposure-fixture'
                        TargetPath = $leakyStage; ArtifactDir = $leakyStage
                        AdapterScript = 'integrations/unity/scan-il2cpp.mjs'; AdapterLabel = 'unity-il2cpp'
                        DisplayCommand = 'node integrations/unity/scan-il2cpp.mjs <artifact> --fail-on none'
                        ExpectedGateExit = 1; ExpectedFindingsTotal = 5; ExpectedByRule = $leakyRules; Runs = $Runs
                    }
                    $corruptFile = Join-Path $corruptStage 'corrupt-magic.dat'
                    $corruptRes = Invoke-Capture -FilePath 'node' -Arguments @($il2cppBuilder, '--emit-case', 'corrupt-magic', $corruptFile) -WorkingDirectory $script:Root
                    [void]$commands.Add('node fixtures/unity-demo/il2cpp/build-fixtures.mjs --emit-case corrupt-magic <WORK>/unity-il2cpp-corrupt/corrupt-magic.dat')
                    if ($corruptRes.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $corruptFile)) {
                        $msg = 'synthetic corrupt-magic IL2CPP metadata control generation failed: node <WORK>/.../build-fixtures.mjs --emit-case corrupt-magic exited with code ' + $corruptRes.ExitCode
                        [void]$scenarioFailures.Add($msg)
                        Add-FailedVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Name 'corrupt-control' -Role 'corrupt-control' -Message $msg -Adapter 'unity-il2cpp' -ExpectedChecks 6
                    } else {
                        $corruptRules = [ordered]@{ 'NREA-IL2CPP-004' = 1 }
                        [void]$commands.Add('node integrations/unity/scan-il2cpp.mjs <WORK>/unity-il2cpp-corrupt/corrupt-magic.dat --json adapter-corrupt-control.json --fail-on high')
                        [void]$commands.Add("nrea benchmark <WORK>/unity-il2cpp-corrupt --command `"node integrations/unity/scan-il2cpp.mjs <WORK>/unity-il2cpp-corrupt/corrupt-magic.dat --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-corrupt-control.json")
                        Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                            RawDir = $rawDir; Name = 'corrupt-control'; Role = 'corrupt-control'
                            TargetPath = $corruptFile; ArtifactDir = $corruptStage
                            AdapterScript = 'integrations/unity/scan-il2cpp.mjs'; AdapterLabel = 'unity-il2cpp'
                            DisplayCommand = 'node integrations/unity/scan-il2cpp.mjs <artifact>/corrupt-magic.dat --fail-on none'
                            ExpectedGateExit = 1; ExpectedFindingsTotal = 1; ExpectedByRule = $corruptRules; Runs = $Runs
                        }
                    }
                }
            }

            'unity-assetbundle' {
                $scenarioObj.kind = 'adapter-scan'
                $scenarioObj.fixture = 'fixtures/unity-demo/assetbundles'
                $scenarioObj.reference_variant = 'fixture-release'
                $scenarioObj.expected_checks = 6
                $abDir = Join-Path $script:Root 'fixtures\unity-demo\assetbundles'
                $pricingSrc = Join-Path $abDir 'pricing-uncompressed.bundle'
                $lz4Src = Join-Path $abDir 'lz4-compressed-info.bundle'
                $abBuilder = Join-Path $abDir 'build-bundles.mjs'
                $abFixtureTest = Join-Path $abDir 'test-fixture.mjs'
                $abAdapter = Join-Path $script:Root 'integrations\unity\scan-unityfs.mjs'
                if (-not (Test-Path -LiteralPath $abDir) -or -not (Test-Path -LiteralPath $pricingSrc) -or -not (Test-Path -LiteralPath $lz4Src) -or -not (Test-Path -LiteralPath $abBuilder) -or -not (Test-Path -LiteralPath $abFixtureTest) -or -not (Test-Path -LiteralPath $abAdapter)) {
                    $skipReason = 'fixtures/unity-demo/assetbundles fixtures/builder/test or integrations/unity/scan-unityfs.mjs missing'
                } elseif (-not $hasNode) {
                    $skipReason = 'node not found on PATH'
                } else {
                    $script:UsedTools.node = $true
                    $scenarioObj.notes = @(
                        'Synthetic UnityFS AssetBundle fixtures (6 deterministic bundles: uncompressed pricing, format-8 catalog-at-end, LZ4/LZMA placeholder-flagged, encrypted-flag and ratio-suspicious); LZ4/LZMA placeholders are not real compressed streams and no real Unity assets or Unity runtime are involved.',
                        'The experimental Unity AssetBundle adapter does bounded metadata parsing only, including pure-JS LZ4/LZ4HC blocks-info decompression in memory; data blocks are never read, decompressed or decrypted and fixtures are never rewritten. Findings/gate exits are deterministic; timings are noisy single-machine samples.',
                        'Directory scan expects 7 findings (0 high, 3 medium, 4 info; gate exit 0 at --fail-on high): NREA-UNITYFS-001=2 (pricing-uncompressed, catalog-atend-v8), NREA-UNITYFS-002=4 (lz4 placeholder -> blocks-info-decompression-failed, lzma placeholder -> blocks-info-compressed, encrypted-flag -> bundle-encrypted, lz4-ratio-suspicious -> decompression-failed), NREA-UNITYFS-004=1 (medium, ratio-suspicious). Single pricing bundle expects 1 medium NREA-UNITYFS-001; single LZ4 placeholder expects 1 info NREA-UNITYFS-002 (partial/uninspected, placeholder not real LZ4).'
                    )
                    $fixtureStage = Join-Path $script:WorkDir 'unity-assetbundle-fixture'
                    $uncompressedStage = Join-Path $script:WorkDir 'unity-assetbundle-single-uncompressed'
                    $lz4Stage = Join-Path $script:WorkDir 'unity-assetbundle-single-lz4-placeholder'
                    New-Item -ItemType Directory -Force -Path $fixtureStage, $uncompressedStage, $lz4Stage | Out-Null
                    Copy-Item -Path (Join-Path $abDir '*') -Destination $fixtureStage -Recurse -Force
                    Copy-Item -LiteralPath $pricingSrc -Destination (Join-Path $uncompressedStage 'pricing-uncompressed.bundle') -Force
                    Copy-Item -LiteralPath $lz4Src -Destination (Join-Path $lz4Stage 'lz4-compressed-info.bundle') -Force
                    $ft = Invoke-UnityAssetBundleFixtureSelfTest -RawDir $rawDir -ExpectedPass 7
                    $scenarioObj.fixture_self_test = $ft
                    [void]$commands.Add('node --test fixtures/unity-demo/assetbundles/test-fixture.mjs  # run in temp copy with LF-normalized .mjs files (bundles byte-exact)')
                    if (-not $ft.passed) { [void]$scenarioFailures.Add("fixture self-test failed: exit=$($ft.exit_code) pass=$($ft.passed_tests)/$($ft.expected_tests)") }
                    $fixtureRules = [ordered]@{
                        'NREA-UNITYFS-001' = 2; 'NREA-UNITYFS-002' = 4; 'NREA-UNITYFS-004' = 1
                    }
                    [void]$commands.Add('node integrations/unity/scan-unityfs.mjs <WORK>/unity-assetbundle-fixture --json adapter-fixture-release.json --fail-on high')
                    [void]$commands.Add("nrea benchmark <WORK>/unity-assetbundle-fixture --command `"node integrations/unity/scan-unityfs.mjs <WORK>/unity-assetbundle-fixture --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-fixture-release.json")
                    Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        RawDir = $rawDir; Name = 'fixture-release'; Role = 'baseline'
                        TargetPath = $fixtureStage; ArtifactDir = $fixtureStage
                        AdapterScript = 'integrations/unity/scan-unityfs.mjs'; AdapterLabel = 'unity-assetbundle'
                        DisplayCommand = 'node integrations/unity/scan-unityfs.mjs <artifact> --fail-on none'
                        ExpectedGateExit = 0; ExpectedFindingsTotal = 7; ExpectedByRule = $fixtureRules; Runs = $Runs
                    }
                    $uncompressedRules = [ordered]@{ 'NREA-UNITYFS-001' = 1 }
                    [void]$commands.Add('node integrations/unity/scan-unityfs.mjs <WORK>/unity-assetbundle-single-uncompressed/pricing-uncompressed.bundle --json adapter-single-uncompressed.json --fail-on high')
                    [void]$commands.Add("nrea benchmark <WORK>/unity-assetbundle-single-uncompressed --command `"node integrations/unity/scan-unityfs.mjs <WORK>/unity-assetbundle-single-uncompressed/pricing-uncompressed.bundle --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-single-uncompressed.json")
                    Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        RawDir = $rawDir; Name = 'single-uncompressed'; Role = 'single-bundle'
                        TargetPath = (Join-Path $uncompressedStage 'pricing-uncompressed.bundle'); ArtifactDir = $uncompressedStage
                        AdapterScript = 'integrations/unity/scan-unityfs.mjs'; AdapterLabel = 'unity-assetbundle'
                        DisplayCommand = 'node integrations/unity/scan-unityfs.mjs <artifact>/pricing-uncompressed.bundle --fail-on none'
                        ExpectedGateExit = 0; ExpectedFindingsTotal = 1; ExpectedByRule = $uncompressedRules; Runs = $Runs
                    }
                    $lz4Rules = [ordered]@{ 'NREA-UNITYFS-002' = 1 }
                    [void]$commands.Add('node integrations/unity/scan-unityfs.mjs <WORK>/unity-assetbundle-single-lz4-placeholder/lz4-compressed-info.bundle --json adapter-single-lz4-placeholder.json --fail-on high')
                    [void]$commands.Add("nrea benchmark <WORK>/unity-assetbundle-single-lz4-placeholder --command `"node integrations/unity/scan-unityfs.mjs <WORK>/unity-assetbundle-single-lz4-placeholder/lz4-compressed-info.bundle --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-single-lz4-placeholder.json")
                    Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        RawDir = $rawDir; Name = 'single-lz4-placeholder'; Role = 'single-bundle'
                        TargetPath = (Join-Path $lz4Stage 'lz4-compressed-info.bundle'); ArtifactDir = $lz4Stage
                        AdapterScript = 'integrations/unity/scan-unityfs.mjs'; AdapterLabel = 'unity-assetbundle'
                        DisplayCommand = 'node integrations/unity/scan-unityfs.mjs <artifact>/lz4-compressed-info.bundle --fail-on none'
                        ExpectedGateExit = 0; ExpectedFindingsTotal = 1; ExpectedByRule = $lz4Rules; Runs = $Runs
                    }
                }
            }

            'web-shield' {
                $scenarioObj.kind = 'adapter-scan'
                $scenarioObj.fixture = 'fixtures/web-demo/release'
                $scenarioObj.reference_variant = 'fixture-release'
                $scenarioObj.expected_checks = 6
                $webDir = Join-Path $script:Root 'fixtures\web-demo'
                $webReleaseSrc = Join-Path $webDir 'release'
                $webBundleSrc = Join-Path $webReleaseSrc 'assets\app.3f9a2c7b.js'
                $webBuilder = Join-Path $webDir 'build-fixture.mjs'
                $webTest = Join-Path $webDir 'fixture-self-test.mjs'
                $webAdapter = Join-Path $script:Root 'integrations\web\scan-web.mjs'
                if (-not (Test-Path -LiteralPath $webReleaseSrc) -or -not (Test-Path -LiteralPath $webBundleSrc) -or -not (Test-Path -LiteralPath $webBuilder) -or -not (Test-Path -LiteralPath $webTest) -or -not (Test-Path -LiteralPath $webAdapter)) {
                    $skipReason = 'fixtures/web-demo release/builder/self-test or integrations/web/scan-web.mjs missing'
                } elseif (-not $hasNode) {
                    $skipReason = 'node not found on PATH'
                } else {
                    $script:UsedTools.node = $true
                    $scenarioObj.notes = @('Synthetic first-party web release fixture (13 files including the gitignored generated .env placeholder) scanned by the experimental Web Shield release-bundle adapter; the clean control release is generated in temp (strict CSP meta, SRI+crossorigin external script, clean API-delegating bundle) and the single-bundle variant scans the fixture minified bundle alone. Adapter scans are bounded in-memory text inspection only; findings/exit codes are deterministic, timings are single-machine samples.')
                    # Stage a temp copy of the fixture tree so the gitignored .env placeholder can be
                    # generated in temp when absent without touching repository fixtures.
                    $webFixtureTmp = Join-Path $script:WorkDir 'web-fixture-source'
                    $webFixtureCopy = Join-Path $webFixtureTmp 'fixtures\web-demo'
                    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $webFixtureCopy) | Out-Null
                    Copy-Item -LiteralPath $webDir -Destination $webFixtureCopy -Recurse -Force
                    $envInCopy = Join-Path $webFixtureCopy 'release\.env'
                    if (-not (Test-Path -LiteralPath $envInCopy)) {
                        [void](Invoke-Capture -FilePath 'node' -Arguments @('fixtures/web-demo/build-fixture.mjs') -WorkingDirectory $webFixtureTmp)
                    }
                    $fixtureStage = Join-Path $script:WorkDir 'web-release-fixture'
                    Copy-Item -LiteralPath (Join-Path $webFixtureCopy 'release') -Destination $fixtureStage -Recurse -Force
                    $cleanStage = Join-Path $script:WorkDir 'web-release-clean'
                    $singleStage = Join-Path $script:WorkDir 'web-release-single'
                    New-Item -ItemType Directory -Force -Path $singleStage | Out-Null
                    Copy-Item -LiteralPath (Join-Path $webFixtureCopy 'release\assets\app.3f9a2c7b.js') -Destination (Join-Path $singleStage 'app.3f9a2c7b.js') -Force
                    $ft = Invoke-ScriptFixtureSelfTest -RawDir $rawDir -FixtureName 'web-demo' -ExpectedPass 12 -TestRelPath 'fixtures/web-demo/fixture-self-test.mjs' -EnsureEnvBuilderRel 'fixtures/web-demo/build-fixture.mjs'
                    $scenarioObj.fixture_self_test = $ft
                    [void]$commands.Add('node fixtures/web-demo/fixture-self-test.mjs  # run in temp copy with LF-normalized text fixtures')
                    if (-not $ft.passed) { [void]$scenarioFailures.Add("fixture self-test failed: exit=$($ft.exit_code) pass=$($ft.passed_tests)/$($ft.expected_tests)") }
                    $fixtureRules = [ordered]@{
                        'NREA-WEB-001' = 1; 'NREA-WEB-002' = 2; 'NREA-WEB-003' = 2; 'NREA-WEB-004' = 3
                        'NREA-WEB-005' = 1; 'NREA-WEB-006' = 1; 'NREA-WEB-007' = 1; 'NREA-WEB-008' = 1
                        'NREA-WEB-009' = 1; 'NREA-WEB-010' = 1; 'NREA-WEB-011' = 1; 'NREA-WEB-012' = 1
                        'NREA-WEB-013' = 1; 'NREA-WEB-014' = 1; 'NREA-WEB-015' = 1; 'NREA-WEB-ARCH-001' = 2
                    }
                    [void]$commands.Add('node integrations/web/scan-web.mjs <WORK>/web-release-fixture --json adapter-fixture-release.json --fail-on high')
                    [void]$commands.Add("nrea benchmark <WORK>/web-release-fixture --command `"node integrations/web/scan-web.mjs <WORK>/web-release-fixture --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-fixture-release.json")
                    Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        RawDir = $rawDir; Name = 'fixture-release'; Role = 'baseline'
                        TargetPath = $fixtureStage; ArtifactDir = $fixtureStage
                        AdapterScript = 'integrations/web/scan-web.mjs'; AdapterLabel = 'web-shield'
                        DisplayCommand = 'node integrations/web/scan-web.mjs <artifact> --fail-on none'
                        ExpectedGateExit = 1; ExpectedFindingsTotal = 21; ExpectedByRule = $fixtureRules; Runs = $Runs
                    }
                    $controlScript = Ensure-ControlScript
                    $cleanRes = Invoke-Capture -FilePath 'node' -Arguments @($controlScript, 'web-clean', 'fixtures/web-demo/build-fixture.mjs', $cleanStage) -WorkingDirectory $script:Root
                    [void]$commands.Add('node <WORK>/make-controls.mjs web-clean fixtures/web-demo/build-fixture.mjs <WORK>/web-release-clean')
                    if ($cleanRes.ExitCode -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $cleanStage 'index.html'))) {
                        $msg = 'synthetic clean web control generation failed: node <WORK>/make-controls.mjs web-clean exited with code ' + $cleanRes.ExitCode
                        [void]$scenarioFailures.Add($msg)
                        Add-FailedVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Name 'clean-control' -Role 'clean-control' -Message $msg -Adapter 'web-shield' -ExpectedChecks 6
                    } else {
                        [void]$commands.Add('node integrations/web/scan-web.mjs <WORK>/web-release-clean --json adapter-clean-control.json --fail-on high')
                        [void]$commands.Add("nrea benchmark <WORK>/web-release-clean --command `"node integrations/web/scan-web.mjs <WORK>/web-release-clean --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-clean-control.json")
                        Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                            RawDir = $rawDir; Name = 'clean-control'; Role = 'clean-control'
                            TargetPath = $cleanStage; ArtifactDir = $cleanStage
                            AdapterScript = 'integrations/web/scan-web.mjs'; AdapterLabel = 'web-shield'
                            DisplayCommand = 'node integrations/web/scan-web.mjs <artifact> --fail-on none'
                            ExpectedGateExit = 0; ExpectedFindingsTotal = 0; ExpectedByRule = @{}; Runs = $Runs
                        }
                    }
                    $singleRules = [ordered]@{
                        'NREA-WEB-002' = 1; 'NREA-WEB-012' = 1; 'NREA-WEB-013' = 1; 'NREA-WEB-ARCH-001' = 1
                    }
                    [void]$commands.Add('node integrations/web/scan-web.mjs <WORK>/web-release-single/app.3f9a2c7b.js --json adapter-single-bundle.json --fail-on high')
                    [void]$commands.Add("nrea benchmark <WORK>/web-release-single --command `"node integrations/web/scan-web.mjs <WORK>/web-release-single/app.3f9a2c7b.js --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-single-bundle.json")
                    Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        RawDir = $rawDir; Name = 'single-bundle'; Role = 'single-bundle'
                        TargetPath = (Join-Path $singleStage 'app.3f9a2c7b.js'); ArtifactDir = $singleStage
                        AdapterScript = 'integrations/web/scan-web.mjs'; AdapterLabel = 'web-shield'
                        DisplayCommand = 'node integrations/web/scan-web.mjs <artifact>/app.3f9a2c7b.js --fail-on none'
                        ExpectedGateExit = 0; ExpectedFindingsTotal = 4; ExpectedByRule = $singleRules; Runs = $Runs
                    }
                }
            }

            'secure-architecture' {
                $scenarioObj.kind = 'adapter-scan'
                $scenarioObj.fixture = 'fixtures/architecture-demo'
                $scenarioObj.reference_variant = 'insecure'
                $scenarioObj.expected_checks = 6
                $archDir = Join-Path $script:Root 'fixtures\architecture-demo'
                $insecureSrc = Join-Path $archDir 'insecure'
                $secureSrc = Join-Path $archDir 'secure'
                $archAdapter = Join-Path $script:Root 'integrations\architecture\scan-architecture.mjs'
                $archTest = Join-Path $archDir 'fixture-self-test.mjs'
                if (-not (Test-Path -LiteralPath $insecureSrc) -or -not (Test-Path -LiteralPath $secureSrc) -or -not (Test-Path -LiteralPath $archAdapter) -or -not (Test-Path -LiteralPath $archTest)) {
                    $skipReason = 'fixtures/architecture-demo insecure/secure trees, self-test or integrations/architecture/scan-architecture.mjs missing'
                } elseif (-not $hasNode) {
                    $skipReason = 'node not found on PATH'
                } else {
                    $script:UsedTools.node = $true
                    $scenarioObj.notes = @('Synthetic Secure Architecture fixture trees (insecure client pricing/licensing/feature-gating/placeholder-secret sources vs secure thin client + server authority source); static heuristic inspection only, no code execution, not semantic proof. Findings/exit codes are deterministic, timings are single-machine samples.')
                    $insecureStage = Join-Path $script:WorkDir 'architecture-insecure'
                    $secureStage = Join-Path $script:WorkDir 'architecture-secure'
                    New-Item -ItemType Directory -Force -Path $insecureStage, $secureStage | Out-Null
                    Copy-Item -Path (Join-Path $insecureSrc '*') -Destination $insecureStage -Recurse -Force
                    Copy-Item -Path (Join-Path $secureSrc '*') -Destination $secureStage -Recurse -Force
                    $ft = Invoke-ScriptFixtureSelfTest -RawDir $rawDir -FixtureName 'architecture-demo' -ExpectedPass 9 -TestRelPath 'fixtures/architecture-demo/fixture-self-test.mjs'
                    $scenarioObj.fixture_self_test = $ft
                    [void]$commands.Add('node fixtures/architecture-demo/fixture-self-test.mjs  # run in temp copy with LF-normalized text fixtures')
                    if (-not $ft.passed) { [void]$scenarioFailures.Add("fixture self-test failed: exit=$($ft.exit_code) pass=$($ft.passed_tests)/$($ft.expected_tests)") }
                    $insecureRules = [ordered]@{
                        'NREA-ARCHA-001' = 1; 'NREA-ARCHA-002' = 1; 'NREA-ARCHA-003' = 1; 'NREA-ARCHA-004' = 1
                    }
                    [void]$commands.Add('node integrations/architecture/scan-architecture.mjs <WORK>/architecture-insecure --json adapter-insecure.json --fail-on high')
                    [void]$commands.Add("nrea benchmark <WORK>/architecture-insecure --command `"node integrations/architecture/scan-architecture.mjs <WORK>/architecture-insecure --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-insecure.json")
                    Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        RawDir = $rawDir; Name = 'insecure'; Role = 'baseline'
                        TargetPath = $insecureStage; ArtifactDir = $insecureStage
                        AdapterScript = 'integrations/architecture/scan-architecture.mjs'; AdapterLabel = 'secure-architecture'
                        DisplayCommand = 'node integrations/architecture/scan-architecture.mjs <artifact> --fail-on none'
                        ExpectedGateExit = 1; ExpectedFindingsTotal = 4; ExpectedByRule = $insecureRules; Runs = $Runs
                    }
                    $secureRules = [ordered]@{ 'NREA-ARCHA-006' = 1 }
                    [void]$commands.Add('node integrations/architecture/scan-architecture.mjs <WORK>/architecture-secure --json adapter-secure.json --fail-on high')
                    [void]$commands.Add("nrea benchmark <WORK>/architecture-secure --command `"node integrations/architecture/scan-architecture.mjs <WORK>/architecture-secure --json <WORK>/bench-report.json --fail-on none`" --runs $Runs --json benchmark-secure.json")
                    Add-AdapterVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Spec @{
                        RawDir = $rawDir; Name = 'secure'; Role = 'secure-fixture'
                        TargetPath = $secureStage; ArtifactDir = $secureStage
                        AdapterScript = 'integrations/architecture/scan-architecture.mjs'; AdapterLabel = 'secure-architecture'
                        DisplayCommand = 'node integrations/architecture/scan-architecture.mjs <artifact> --fail-on none'
                        ExpectedGateExit = 0; ExpectedFindingsTotal = 1; ExpectedByRule = $secureRules; Runs = $Runs
                    }
                }
            }

            'asset-vault' {
                $scenarioObj.kind = 'asset-crypto'
                $scenarioObj.fixture = 'synthetic 3145851-byte asset + throwaway keys generated in temp'
                $scenarioObj.reference_variant = 'encrypt'
                $scenarioObj.expected_checks = 5
                $assetRuns = $script:AssetRuns
                $assetsHelp = Invoke-Capture -FilePath $nrea -Arguments @('assets', '--help') -WorkingDirectory $script:Root
                if ($assetsHelp.ExitCode -ne 0) {
                    $skipReason = 'nrea assets subcommand unavailable in target/release/nrea.exe'
                } else {
                    $script:UsedTools.asset_vault = $true
                    $scenarioObj.notes = @("Synthetic 3145851-byte (3 MiB + 123 bytes, 4 AES-GCM chunks) deterministic asset and throwaway keys generated in temp; key material never written to raw evidence; timings are wall-clock Stopwatch measurements around each nrea subprocess (memory NOT MEASURED); asset runs capped at 5 (actual=$assetRuns).")
                    [void]$commands.Add('nrea assets keygen --out <WORK>/asset-vault/keys/old.key')
                    [void]$commands.Add('nrea assets keygen --out <WORK>/asset-vault/keys/new.key')
                    [void]$commands.Add('nrea assets encrypt <WORK>/asset-vault/asset.dat --output <WORK>/asset-vault/encrypt-runs/enc-N.enc --key-file <WORK>/asset-vault/keys/old.key --aad assets/asset.dat:v1 --json <WORK>/asset-vault/encrypt-runs/enc-N.json')
                    [void]$commands.Add('nrea assets decrypt <WORK>/asset-vault/encrypt-runs/enc-0.enc --output <WORK>/asset-vault/decrypt-keyfile-runs/dec-N.dat --key-file <WORK>/asset-vault/keys/old.key --aad assets/asset.dat:v1 --json <WORK>/asset-vault/decrypt-keyfile-runs/dec-N.json')
                    [void]$commands.Add('nrea assets decrypt <WORK>/asset-vault/encrypt-runs/enc-0.enc --output <WORK>/asset-vault/decrypt-keyring-runs/dec-N.dat --keyring <WORK>/asset-vault/keys/keyring --aad assets/asset.dat:v1 --json <WORK>/asset-vault/decrypt-keyring-runs/dec-N.json')
                    [void]$commands.Add('nrea assets rotate <WORK>/asset-vault/encrypt-runs/enc-0.enc --output <WORK>/asset-vault/rotate-runs/rot-N.enc --old-key-file <WORK>/asset-vault/keys/old.key --new-key-file <WORK>/asset-vault/keys/new.key --aad assets/asset.dat:v1 --json <WORK>/asset-vault/rotate-runs/rot-N.json')
                    [void]$commands.Add('nrea assets decrypt <WORK>/asset-vault/rotate-runs/rot-0.enc --output <WORK>/asset-vault/decrypt-rotated-runs/dec-N.dat --key-file <WORK>/asset-vault/keys/new.key --aad assets/asset.dat:v1 --json <WORK>/asset-vault/decrypt-rotated-runs/dec-N.json')
                    $assetWork = Join-Path $script:WorkDir 'asset-vault'
                    $keysDir = Join-Path $assetWork 'keys'
                    $keyringDir = Join-Path $keysDir 'keyring'
                    $assetPath = Join-Path $assetWork 'asset.dat'
                    $aad = 'assets/asset.dat:v1'
                    $assetBytes = [int64]3145851
                    $expectedChunks = 4
                    $assetTimingMethod = 'wall-clock ms via System.Diagnostics.Stopwatch around each nrea assets subprocess (includes process startup)'
                    $assetMemoryMeasurement = 'NOT MEASURED (asset operations timed via Stopwatch; no direct-child working-set sampler)'
                    $assetVariantNames = @('encrypt', 'decrypt-keyfile', 'decrypt-keyring', 'rotate', 'decrypt-rotated')
                    $assetFatal = $null
                    try {
                        New-Item -ItemType Directory -Force -Path $assetWork, $keysDir, $keyringDir | Out-Null
                        $oldKeyPath = Join-Path $keysDir 'old.key'
                        $newKeyPath = Join-Path $keysDir 'new.key'
                        $kgOld = Invoke-Capture -FilePath $nrea -Arguments @('assets', 'keygen', '--out', $oldKeyPath) -WorkingDirectory $script:Root
                        $kgNew = Invoke-Capture -FilePath $nrea -Arguments @('assets', 'keygen', '--out', $newKeyPath) -WorkingDirectory $script:Root
                        if ($kgOld.ExitCode -ne 0 -or $kgNew.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $oldKeyPath) -or -not (Test-Path -LiteralPath $newKeyPath)) {
                            throw ("asset keygen failed: old exit=$($kgOld.ExitCode) new exit=$($kgNew.ExitCode): " + (Scrub-Text (Limit-Text ($kgOld.Output + ' ' + $kgNew.Output) 250)))
                        }
                        $oldKeyObj = (Read-Utf8 $oldKeyPath) | ConvertFrom-Json
                        $newKeyObj = (Read-Utf8 $newKeyPath) | ConvertFrom-Json
                        $oldKeyHex = [string]$oldKeyObj.key
                        $newKeyHex = [string]$newKeyObj.key
                        $oldKeyId = [string]$oldKeyObj.key_id
                        $newKeyId = [string]$newKeyObj.key_id
                        if (-not $oldKeyHex -or -not $newKeyHex -or -not $oldKeyId -or -not $newKeyId) { throw 'keygen key files missing key/key_id fields' }
                        if ($oldKeyHex -match '[^0-9a-fA-F]' -or $newKeyHex -match '[^0-9a-fA-F]' -or $oldKeyHex.Length -ne 64 -or $newKeyHex.Length -ne 64) { throw 'keygen key material is not 64 hex chars' }
                        [void]$script:ForbiddenValues.Add($oldKeyHex)
                        [void]$script:ForbiddenValues.Add($newKeyHex)
                        $keyIdOk = $true
                        foreach ($pair in @(@($oldKeyHex, $oldKeyId), @($newKeyHex, $newKeyId))) {
                            $keyBytes = New-Object byte[] 32
                            for ($bi = 0; $bi -lt 32; $bi++) { $keyBytes[$bi] = [Convert]::ToByte(([string]$pair[0]).Substring($bi * 2, 2), 16) }
                            $sha = [System.Security.Cryptography.SHA256]::Create()
                            try { $digest = $sha.ComputeHash($keyBytes) } finally { $sha.Dispose() }
                            $derived = ''
                            for ($di = 0; $di -lt 8; $di++) { $derived += $digest[$di].ToString('x2') }
                            if ($derived -ne [string]$pair[1]) { $keyIdOk = $false }
                        }
                        if (-not $keyIdOk) { throw 'key_id derivation check failed' }
                        if ($oldKeyId -eq $newKeyId) { throw 'old and new key_id unexpectedly equal' }
                        Copy-Item -LiteralPath $oldKeyPath -Destination (Join-Path $keyringDir 'old.key') -Force
                        Copy-Item -LiteralPath $newKeyPath -Destination (Join-Path $keyringDir 'new.key') -Force
                        $pattern = New-Object byte[] 4096
                        for ($pi = 0; $pi -lt $pattern.Length; $pi++) { $pattern[$pi] = [byte](($pi * 31 + 17) % 256) }
                        $fs = [System.IO.File]::Create($assetPath)
                        try {
                            $remaining = $assetBytes
                            while ($remaining -gt 0) {
                                $n = [int][Math]::Min([int64]$pattern.Length, $remaining)
                                $fs.Write($pattern, 0, $n)
                                $remaining -= $n
                            }
                        } finally { $fs.Dispose() }
                        $actualAssetBytes = [int64](Get-Item -LiteralPath $assetPath).Length
                        if ($actualAssetBytes -ne $assetBytes) { throw "synthetic asset size mismatch: $actualAssetBytes != $assetBytes" }
                        $assetSha = Get-FileSha256 -Path $assetPath
                        $setupChecks = @(
                            [ordered]@{ name = 'keygen_exit_codes'; expected = '0/0'; actual = "$($kgOld.ExitCode)/$($kgNew.ExitCode)"; passed = ($kgOld.ExitCode -eq 0 -and $kgNew.ExitCode -eq 0) },
                            [ordered]@{ name = 'key_id_derivation'; expected = 'sha256(key) first 8 bytes'; actual = 'match'; passed = $keyIdOk },
                            [ordered]@{ name = 'distinct_key_ids'; expected = 'old != new'; actual = ($oldKeyId -ne $newKeyId); passed = ($oldKeyId -ne $newKeyId) },
                            [ordered]@{ name = 'asset_size_bytes'; expected = $assetBytes; actual = $actualAssetBytes; passed = ($actualAssetBytes -eq $assetBytes) }
                        )
                        $setupFailed = @()
                        foreach ($c in $setupChecks) { if (-not $c.passed) { $setupFailed += $c.name } }
                        if ($setupFailed.Count -gt 0) { throw ('setup checks failed: ' + ($setupFailed -join ', ')) }

                        # --- encrypt ---
                        $encDir = Join-Path $assetWork 'encrypt-runs'
                        New-Item -ItemType Directory -Force -Path $encDir | Out-Null
                        $encRaw = @()
                        $encPassedRuns = 0
                        $encCheckPass = @($true, $true, $true, $true, $true)
                        $encFailures = New-Object System.Collections.ArrayList
                        $encFirstReport = $null
                        $baseEncPath = $null
                        $baseEncBytes = [int64]0
                        for ($i = 0; $i -lt $assetRuns; $i++) {
                            $outPath = Join-Path $encDir "enc-$i.enc"
                            $reportPath = Join-Path $encDir "enc-$i.json"
                            $run = Invoke-TimedCapture -FilePath $nrea -Arguments @('assets', 'encrypt', $assetPath, '--output', $outPath, '--key-file', $oldKeyPath, '--aad', $aad, '--json', $reportPath) -WorkingDirectory $script:Root
                            $encRaw += $run.ElapsedMs
                            if ($run.Result.ExitCode -eq 0) { $encPassedRuns += 1 }
                            $r = $null
                            if (Test-Path -LiteralPath $reportPath) { try { $r = (Read-Utf8 $reportPath) | ConvertFrom-Json } catch { $r = $null } }
                            $outLen = [int64]0
                            $magicOk = $false
                            if (Test-Path -LiteralPath $outPath) {
                                $outLen = [int64](Get-Item -LiteralPath $outPath).Length
                                $fsr = [System.IO.File]::OpenRead($outPath)
                                try {
                                    $mbuf = New-Object byte[] 28
                                    [void]$fsr.Read($mbuf, 0, 28)
                                    $magicOk = ([System.Text.Encoding]::ASCII.GetString($mbuf) -eq "nrea-asset-encrypted-stream`n")
                                } finally { $fsr.Dispose() }
                            }
                            $c1 = ($run.Result.ExitCode -eq 0 -and (Test-Path -LiteralPath $outPath) -and $null -ne $r)
                            $c2 = ($null -ne $r -and [string]$r.format -eq 'stream' -and [string]$r.algorithm -eq 'aes-256-gcm' -and [int]$r.chunks -eq $expectedChunks -and $null -eq $r.nonce)
                            $c3 = ($null -ne $r -and [int64]$r.plaintext_bytes -eq $assetBytes -and [string]$r.plaintext_sha256 -eq $assetSha)
                            $c4 = ($null -ne $r -and [int64]$r.envelope_bytes -eq $outLen -and $magicOk)
                            $c5 = ($null -ne $r -and [string]$r.key_id -eq $oldKeyId)
                            $runChecks = @($c1, $c2, $c3, $c4, $c5)
                            for ($ci = 0; $ci -lt 5; $ci++) { if (-not $runChecks[$ci]) { $encCheckPass[$ci] = $false } }
                            if (-not ($c1 -and $c2 -and $c3 -and $c4 -and $c5)) {
                                [void]$encFailures.Add("encrypt run $i failed checks (exit=$($run.Result.ExitCode)): " + (Scrub-Text (Limit-Text $run.Result.Output 200)))
                            }
                            if ($i -eq 0) {
                                $baseEncPath = $outPath
                                $baseEncBytes = $outLen
                                if (Test-Path -LiteralPath $reportPath) { $encFirstReport = Read-Utf8 $reportPath }
                            }
                        }
                        $encPassedChecks = 0
                        foreach ($p in $encCheckPass) { if ($p) { $encPassedChecks += 1 } }
                        $encDetails = [ordered]@{
                            operation = 'encrypt'; key_id = $oldKeyId; plaintext_bytes = $assetBytes; plaintext_sha256 = $assetSha
                            envelope_bytes = $baseEncBytes; chunks = $expectedChunks; aad = $aad; timing_method = $assetTimingMethod
                        }
                        $encFunc = "operation=encrypt (MEASURED): runs=$assetRuns exit0=$encPassedRuns checks=$encPassedChecks/5`ncheck_names: exit_and_report, stream_format_chunks, plaintext_bytes_sha, envelope_bytes_magic, key_id`n"
                        $encVariant = Complete-TimedVariant -RawDir $rawDir -Name 'encrypt' -Role 'baseline' -RawMs $encRaw -PassedRuns $encPassedRuns -ExpectedChecks 5 `
                            -CheckNames @('exit_and_report', 'stream_format_chunks', 'plaintext_bytes_sha', 'envelope_bytes_magic', 'key_id') -CheckPass $encCheckPass -Failures $encFailures `
                            -ReportText $(if ($encFirstReport) { $encFirstReport.TrimEnd() + "`n" } else { '' }) -FunctionalText $encFunc -Details $encDetails -ArtifactBytes $baseEncBytes `
                            -CommandDisplay 'nrea assets encrypt <artifact>/asset.dat --output <artifact>/enc-N.enc --key-file <WORK>/keys/old.key --aad assets/asset.dat:v1' `
                            -TimingMethod $assetTimingMethod -MemoryMeasurement $assetMemoryMeasurement
                        Add-MeasuredVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -Variant $encVariant
                        if (-not $baseEncPath -or -not (Test-Path -LiteralPath $baseEncPath)) { throw 'encrypt variant did not produce a base encrypted file' }
                        $baseEncSha = Get-FileSha256 -Path $baseEncPath

                        # --- decrypt with key-file ---
                        $decDir = Join-Path $assetWork 'decrypt-keyfile-runs'
                        New-Item -ItemType Directory -Force -Path $decDir | Out-Null
                        $decRaw = @(); $decPassedRuns = 0; $decCheckPass = @($true, $true, $true, $true, $true); $decFailures = New-Object System.Collections.ArrayList; $decFirstReport = $null
                        for ($i = 0; $i -lt $assetRuns; $i++) {
                            $outPath = Join-Path $decDir "dec-$i.dat"
                            $reportPath = Join-Path $decDir "dec-$i.json"
                            $run = Invoke-TimedCapture -FilePath $nrea -Arguments @('assets', 'decrypt', $baseEncPath, '--output', $outPath, '--key-file', $oldKeyPath, '--aad', $aad, '--json', $reportPath) -WorkingDirectory $script:Root
                            $decRaw += $run.ElapsedMs
                            if ($run.Result.ExitCode -eq 0) { $decPassedRuns += 1 }
                            $r = $null
                            if (Test-Path -LiteralPath $reportPath) { try { $r = (Read-Utf8 $reportPath) | ConvertFrom-Json } catch { $r = $null } }
                            $outSha = ''
                            if (Test-Path -LiteralPath $outPath) { $outSha = Get-FileSha256 -Path $outPath }
                            $c1 = ($run.Result.ExitCode -eq 0 -and (Test-Path -LiteralPath $outPath) -and $null -ne $r)
                            $c2 = ($null -ne $r -and [string]$r.algorithm -eq 'aes-256-gcm' -and [string]$r.key_id -eq $oldKeyId -and [int]$r.chunks -eq $expectedChunks)
                            $c3 = ($null -ne $r -and [int64]$r.plaintext_bytes -eq $assetBytes -and [string]$r.plaintext_sha256 -eq $assetSha)
                            $c4 = ($outSha -eq $assetSha)
                            $c5 = ($null -ne $r -and [int64]$r.envelope_bytes -eq $baseEncBytes)
                            $runChecks = @($c1, $c2, $c3, $c4, $c5)
                            for ($ci = 0; $ci -lt 5; $ci++) { if (-not $runChecks[$ci]) { $decCheckPass[$ci] = $false } }
                            if (-not ($c1 -and $c2 -and $c3 -and $c4 -and $c5)) { [void]$decFailures.Add("decrypt-keyfile run $i failed checks (exit=$($run.Result.ExitCode)): " + (Scrub-Text (Limit-Text $run.Result.Output 200))) }
                            if ($i -eq 0 -and (Test-Path -LiteralPath $reportPath)) { $decFirstReport = Read-Utf8 $reportPath }
                        }
                        $decPassedChecks = 0; foreach ($p in $decCheckPass) { if ($p) { $decPassedChecks += 1 } }
                        $decDetails = [ordered]@{ operation = 'decrypt'; key_source = 'key-file (old key)'; key_id = $oldKeyId; plaintext_bytes = $assetBytes; plaintext_sha256 = $assetSha; byte_identical = ($decPassedRuns -gt 0 -and $decCheckPass[3]); envelope_bytes = $baseEncBytes; chunks = $expectedChunks; aad = $aad; timing_method = $assetTimingMethod }
                        $decFunc = "operation=decrypt --key-file (MEASURED): runs=$assetRuns exit0=$decPassedRuns checks=$decPassedChecks/5`ncheck_names: exit_and_report, algorithm_key_chunks, plaintext_bytes_sha, output_sha_identical, envelope_bytes`n"
                        $decVariant = Complete-TimedVariant -RawDir $rawDir -Name 'decrypt-keyfile' -Role 'operation' -RawMs $decRaw -PassedRuns $decPassedRuns -ExpectedChecks 5 `
                            -CheckNames @('exit_and_report', 'algorithm_key_chunks', 'plaintext_bytes_sha', 'output_sha_identical', 'envelope_bytes') -CheckPass $decCheckPass -Failures $decFailures `
                            -ReportText $(if ($decFirstReport) { $decFirstReport.TrimEnd() + "`n" } else { '' }) -FunctionalText $decFunc -Details $decDetails -ArtifactBytes $assetBytes `
                            -CommandDisplay 'nrea assets decrypt <artifact>/enc-0.enc --output <artifact>/dec-N.dat --key-file <WORK>/keys/old.key --aad assets/asset.dat:v1' `
                            -TimingMethod $assetTimingMethod -MemoryMeasurement $assetMemoryMeasurement
                        Add-MeasuredVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -Variant $decVariant

                        # --- decrypt with keyring ---
                        $krDir = Join-Path $assetWork 'decrypt-keyring-runs'
                        New-Item -ItemType Directory -Force -Path $krDir | Out-Null
                        $krRaw = @(); $krPassedRuns = 0; $krCheckPass = @($true, $true, $true, $true, $true); $krFailures = New-Object System.Collections.ArrayList; $krFirstReport = $null
                        for ($i = 0; $i -lt $assetRuns; $i++) {
                            $outPath = Join-Path $krDir "dec-$i.dat"
                            $reportPath = Join-Path $krDir "dec-$i.json"
                            $run = Invoke-TimedCapture -FilePath $nrea -Arguments @('assets', 'decrypt', $baseEncPath, '--output', $outPath, '--keyring', $keyringDir, '--aad', $aad, '--json', $reportPath) -WorkingDirectory $script:Root
                            $krRaw += $run.ElapsedMs
                            if ($run.Result.ExitCode -eq 0) { $krPassedRuns += 1 }
                            $r = $null
                            if (Test-Path -LiteralPath $reportPath) { try { $r = (Read-Utf8 $reportPath) | ConvertFrom-Json } catch { $r = $null } }
                            $outSha = ''
                            if (Test-Path -LiteralPath $outPath) { $outSha = Get-FileSha256 -Path $outPath }
                            $c1 = ($run.Result.ExitCode -eq 0 -and (Test-Path -LiteralPath $outPath) -and $null -ne $r)
                            $c2 = ($null -ne $r -and [string]$r.algorithm -eq 'aes-256-gcm' -and [string]$r.key_id -eq $oldKeyId -and [int]$r.chunks -eq $expectedChunks)
                            $c3 = ($null -ne $r -and [int64]$r.plaintext_bytes -eq $assetBytes -and [string]$r.plaintext_sha256 -eq $assetSha)
                            $c4 = ($outSha -eq $assetSha)
                            $c5 = ($null -ne $r -and [int64]$r.envelope_bytes -eq $baseEncBytes)
                            $runChecks = @($c1, $c2, $c3, $c4, $c5)
                            for ($ci = 0; $ci -lt 5; $ci++) { if (-not $runChecks[$ci]) { $krCheckPass[$ci] = $false } }
                            if (-not ($c1 -and $c2 -and $c3 -and $c4 -and $c5)) { [void]$krFailures.Add("decrypt-keyring run $i failed checks (exit=$($run.Result.ExitCode)): " + (Scrub-Text (Limit-Text $run.Result.Output 200))) }
                            if ($i -eq 0 -and (Test-Path -LiteralPath $reportPath)) { $krFirstReport = Read-Utf8 $reportPath }
                        }
                        $krPassedChecks = 0; foreach ($p in $krCheckPass) { if ($p) { $krPassedChecks += 1 } }
                        $krDetails = [ordered]@{ operation = 'decrypt'; key_source = 'keyring'; keyring_entries = 2; matched_key_id = $oldKeyId; plaintext_bytes = $assetBytes; plaintext_sha256 = $assetSha; byte_identical = ($krPassedRuns -gt 0 -and $krCheckPass[3]); envelope_bytes = $baseEncBytes; chunks = $expectedChunks; aad = $aad; timing_method = $assetTimingMethod }
                        $krFunc = "operation=decrypt --keyring (MEASURED): runs=$assetRuns exit0=$krPassedRuns checks=$krPassedChecks/5`ncheck_names: exit_and_report, algorithm_key_chunks, plaintext_bytes_sha, output_sha_identical, envelope_bytes`n"
                        $krVariant = Complete-TimedVariant -RawDir $rawDir -Name 'decrypt-keyring' -Role 'operation' -RawMs $krRaw -PassedRuns $krPassedRuns -ExpectedChecks 5 `
                            -CheckNames @('exit_and_report', 'algorithm_key_chunks', 'plaintext_bytes_sha', 'output_sha_identical', 'envelope_bytes') -CheckPass $krCheckPass -Failures $krFailures `
                            -ReportText $(if ($krFirstReport) { $krFirstReport.TrimEnd() + "`n" } else { '' }) -FunctionalText $krFunc -Details $krDetails -ArtifactBytes $assetBytes `
                            -CommandDisplay 'nrea assets decrypt <artifact>/enc-0.enc --output <artifact>/dec-N.dat --keyring <WORK>/keys/keyring --aad assets/asset.dat:v1' `
                            -TimingMethod $assetTimingMethod -MemoryMeasurement $assetMemoryMeasurement
                        Add-MeasuredVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -Variant $krVariant

                        # --- rotate ---
                        $rotDir = Join-Path $assetWork 'rotate-runs'
                        New-Item -ItemType Directory -Force -Path $rotDir | Out-Null
                        $rotRaw = @(); $rotPassedRuns = 0; $rotCheckPass = @($true, $true, $true, $true, $true); $rotFailures = New-Object System.Collections.ArrayList; $rotFirstReport = $null; $rotatedBasePath = $null; $rotatedBaseBytes = [int64]0
                        for ($i = 0; $i -lt $assetRuns; $i++) {
                            $outPath = Join-Path $rotDir "rot-$i.enc"
                            $reportPath = Join-Path $rotDir "rot-$i.json"
                            $run = Invoke-TimedCapture -FilePath $nrea -Arguments @('assets', 'rotate', $baseEncPath, '--output', $outPath, '--old-key-file', $oldKeyPath, '--new-key-file', $newKeyPath, '--aad', $aad, '--json', $reportPath) -WorkingDirectory $script:Root
                            $rotRaw += $run.ElapsedMs
                            if ($run.Result.ExitCode -eq 0) { $rotPassedRuns += 1 }
                            $r = $null
                            if (Test-Path -LiteralPath $reportPath) { try { $r = (Read-Utf8 $reportPath) | ConvertFrom-Json } catch { $r = $null } }
                            $outLen = [int64]0; $magicOk = $false; $outSha = ''
                            if (Test-Path -LiteralPath $outPath) {
                                $outLen = [int64](Get-Item -LiteralPath $outPath).Length
                                $outSha = Get-FileSha256 -Path $outPath
                                $fsr = [System.IO.File]::OpenRead($outPath)
                                try {
                                    $mbuf = New-Object byte[] 28
                                    [void]$fsr.Read($mbuf, 0, 28)
                                    $magicOk = ([System.Text.Encoding]::ASCII.GetString($mbuf) -eq "nrea-asset-encrypted-stream`n")
                                } finally { $fsr.Dispose() }
                            }
                            $c1 = ($run.Result.ExitCode -eq 0 -and (Test-Path -LiteralPath $outPath) -and $null -ne $r)
                            $c2 = ($null -ne $r -and [string]$r.algorithm -eq 'aes-256-gcm' -and [string]$r.format -eq 'stream' -and [string]$r.input_format -eq 'stream' -and [int]$r.chunks -eq $expectedChunks)
                            $c3 = ($null -ne $r -and [string]$r.old_key_id -eq $oldKeyId -and [string]$r.new_key_id -eq $newKeyId -and $oldKeyId -ne $newKeyId)
                            $c4 = ($null -ne $r -and [int64]$r.plaintext_bytes -eq $assetBytes -and [string]$r.plaintext_sha256 -eq $assetSha)
                            $c5 = ($null -ne $r -and [int64]$r.envelope_bytes -eq $outLen -and $magicOk -and $outSha -ne $baseEncSha)
                            $runChecks = @($c1, $c2, $c3, $c4, $c5)
                            for ($ci = 0; $ci -lt 5; $ci++) { if (-not $runChecks[$ci]) { $rotCheckPass[$ci] = $false } }
                            if (-not ($c1 -and $c2 -and $c3 -and $c4 -and $c5)) { [void]$rotFailures.Add("rotate run $i failed checks (exit=$($run.Result.ExitCode)): " + (Scrub-Text (Limit-Text $run.Result.Output 200))) }
                            if ($i -eq 0) {
                                $rotatedBasePath = $outPath
                                $rotatedBaseBytes = $outLen
                                if (Test-Path -LiteralPath $reportPath) { $rotFirstReport = Read-Utf8 $reportPath }
                            }
                        }
                        $rotPassedChecks = 0; foreach ($p in $rotCheckPass) { if ($p) { $rotPassedChecks += 1 } }
                        $rotDetails = [ordered]@{ operation = 'rotate'; old_key_id = $oldKeyId; new_key_id = $newKeyId; key_ids_differ = ($oldKeyId -ne $newKeyId); input_format = 'stream'; format = 'stream'; plaintext_bytes = $assetBytes; plaintext_sha256 = $assetSha; envelope_bytes = $rotatedBaseBytes; chunks = $expectedChunks; aad = $aad; timing_method = $assetTimingMethod }
                        $rotFunc = "operation=rotate (MEASURED): runs=$assetRuns exit0=$rotPassedRuns checks=$rotPassedChecks/5`ncheck_names: exit_and_report, stream_formats_chunks, key_id_rotation, plaintext_bytes_sha, fresh_envelope_bytes_magic`n"
                        $rotVariant = Complete-TimedVariant -RawDir $rawDir -Name 'rotate' -Role 'operation' -RawMs $rotRaw -PassedRuns $rotPassedRuns -ExpectedChecks 5 `
                            -CheckNames @('exit_and_report', 'stream_formats_chunks', 'key_id_rotation', 'plaintext_bytes_sha', 'fresh_envelope_bytes_magic') -CheckPass $rotCheckPass -Failures $rotFailures `
                            -ReportText $(if ($rotFirstReport) { $rotFirstReport.TrimEnd() + "`n" } else { '' }) -FunctionalText $rotFunc -Details $rotDetails -ArtifactBytes $rotatedBaseBytes `
                            -CommandDisplay 'nrea assets rotate <artifact>/enc-0.enc --output <artifact>/rot-N.enc --old-key-file <WORK>/keys/old.key --new-key-file <WORK>/keys/new.key --aad assets/asset.dat:v1' `
                            -TimingMethod $assetTimingMethod -MemoryMeasurement $assetMemoryMeasurement
                        Add-MeasuredVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -Variant $rotVariant
                        if (-not $rotatedBasePath -or -not (Test-Path -LiteralPath $rotatedBasePath)) { throw 'rotate variant did not produce a rotated encrypted file' }

                        # --- decrypt rotated with new key ---
                        $rdDir = Join-Path $assetWork 'decrypt-rotated-runs'
                        New-Item -ItemType Directory -Force -Path $rdDir | Out-Null
                        $rdRaw = @(); $rdPassedRuns = 0; $rdCheckPass = @($true, $true, $true, $true, $true); $rdFailures = New-Object System.Collections.ArrayList; $rdFirstReport = $null
                        for ($i = 0; $i -lt $assetRuns; $i++) {
                            $outPath = Join-Path $rdDir "dec-$i.dat"
                            $reportPath = Join-Path $rdDir "dec-$i.json"
                            $run = Invoke-TimedCapture -FilePath $nrea -Arguments @('assets', 'decrypt', $rotatedBasePath, '--output', $outPath, '--key-file', $newKeyPath, '--aad', $aad, '--json', $reportPath) -WorkingDirectory $script:Root
                            $rdRaw += $run.ElapsedMs
                            if ($run.Result.ExitCode -eq 0) { $rdPassedRuns += 1 }
                            $r = $null
                            if (Test-Path -LiteralPath $reportPath) { try { $r = (Read-Utf8 $reportPath) | ConvertFrom-Json } catch { $r = $null } }
                            $outSha = ''
                            if (Test-Path -LiteralPath $outPath) { $outSha = Get-FileSha256 -Path $outPath }
                            $c1 = ($run.Result.ExitCode -eq 0 -and (Test-Path -LiteralPath $outPath) -and $null -ne $r)
                            $c2 = ($null -ne $r -and [string]$r.algorithm -eq 'aes-256-gcm' -and [string]$r.key_id -eq $newKeyId -and [int]$r.chunks -eq $expectedChunks)
                            $c3 = ($null -ne $r -and [int64]$r.plaintext_bytes -eq $assetBytes -and [string]$r.plaintext_sha256 -eq $assetSha)
                            $c4 = ($outSha -eq $assetSha)
                            $c5 = ($null -ne $r -and [int64]$r.envelope_bytes -eq $rotatedBaseBytes)
                            $runChecks = @($c1, $c2, $c3, $c4, $c5)
                            for ($ci = 0; $ci -lt 5; $ci++) { if (-not $runChecks[$ci]) { $rdCheckPass[$ci] = $false } }
                            if (-not ($c1 -and $c2 -and $c3 -and $c4 -and $c5)) { [void]$rdFailures.Add("decrypt-rotated run $i failed checks (exit=$($run.Result.ExitCode)): " + (Scrub-Text (Limit-Text $run.Result.Output 200))) }
                            if ($i -eq 0 -and (Test-Path -LiteralPath $reportPath)) { $rdFirstReport = Read-Utf8 $reportPath }
                        }
                        $rdPassedChecks = 0; foreach ($p in $rdCheckPass) { if ($p) { $rdPassedChecks += 1 } }
                        $rdDetails = [ordered]@{ operation = 'decrypt-rotated'; key_source = 'key-file (new key)'; key_id = $newKeyId; plaintext_bytes = $assetBytes; plaintext_sha256 = $assetSha; byte_identical = ($rdPassedRuns -gt 0 -and $rdCheckPass[3]); envelope_bytes = $rotatedBaseBytes; chunks = $expectedChunks; aad = $aad; timing_method = $assetTimingMethod }
                        $rdFunc = "operation=decrypt rotated --key-file new (MEASURED): runs=$assetRuns exit0=$rdPassedRuns checks=$rdPassedChecks/5`ncheck_names: exit_and_report, algorithm_new_key_chunks, plaintext_bytes_sha, output_sha_identical, envelope_bytes`n"
                        $rdVariant = Complete-TimedVariant -RawDir $rawDir -Name 'decrypt-rotated' -Role 'operation' -RawMs $rdRaw -PassedRuns $rdPassedRuns -ExpectedChecks 5 `
                            -CheckNames @('exit_and_report', 'algorithm_new_key_chunks', 'plaintext_bytes_sha', 'output_sha_identical', 'envelope_bytes') -CheckPass $rdCheckPass -Failures $rdFailures `
                            -ReportText $(if ($rdFirstReport) { $rdFirstReport.TrimEnd() + "`n" } else { '' }) -FunctionalText $rdFunc -Details $rdDetails -ArtifactBytes $assetBytes `
                            -CommandDisplay 'nrea assets decrypt <artifact>/rot-0.enc --output <artifact>/dec-N.dat --key-file <WORK>/keys/new.key --aad assets/asset.dat:v1' `
                            -TimingMethod $assetTimingMethod -MemoryMeasurement $assetMemoryMeasurement
                        Add-MeasuredVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -Variant $rdVariant

                        # --- fail-closed negative checks (not timed) ---
                        $negDir = Join-Path $assetWork 'negative'
                        New-Item -ItemType Directory -Force -Path $negDir | Out-Null
                        $newOnlyRing = Join-Path $keysDir 'keyring-new-only'
                        New-Item -ItemType Directory -Force -Path $newOnlyRing | Out-Null
                        Copy-Item -LiteralPath $newKeyPath -Destination (Join-Path $newOnlyRing 'new.key') -Force
                        $tamperedPath = Join-Path $negDir 'tampered.enc'
                        Copy-Item -LiteralPath $baseEncPath -Destination $tamperedPath -Force
                        $tfs = [System.IO.File]::Open($tamperedPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite)
                        try {
                            [void]$tfs.Seek(-1, [System.IO.SeekOrigin]::End)
                            $lastByte = $tfs.ReadByte()
                            [void]$tfs.Seek(-1, [System.IO.SeekOrigin]::End)
                            $tfs.WriteByte([byte](($lastByte -bxor 0xff)))
                        } finally { $tfs.Dispose() }
                        $runNegative = {
                            param([string]$CheckName, [string[]]$CliArgs, [string]$OutPath)
                            $r = Invoke-Capture -FilePath $nrea -Arguments $CliArgs -WorkingDirectory $script:Root
                            $exists = Test-Path -LiteralPath $OutPath
                            $ok = ([int]$r.ExitCode -eq 1 -and -not $exists)
                            return [ordered]@{
                                name = $CheckName
                                exit_code = [int]$r.ExitCode
                                expected_exit_code = 1
                                output_exists = [bool]$exists
                                passed = [bool]$ok
                                output = (Scrub-Text (Limit-Text $r.Output 200))
                            }
                        }
                        $negativeResults = @()
                        $negativeResults += (& $runNegative -CheckName 'wrong_key_decrypt' -CliArgs @('assets', 'decrypt', $baseEncPath, '--output', (Join-Path $negDir 'wrong-key.dat'), '--key-file', $newKeyPath, '--aad', $aad) -OutPath (Join-Path $negDir 'wrong-key.dat'))
                        $negativeResults += (& $runNegative -CheckName 'keyring_missing_key' -CliArgs @('assets', 'decrypt', $baseEncPath, '--output', (Join-Path $negDir 'keyring.dat'), '--keyring', $newOnlyRing, '--aad', $aad) -OutPath (Join-Path $negDir 'keyring.dat'))
                        $negativeResults += (& $runNegative -CheckName 'wrong_aad_decrypt' -CliArgs @('assets', 'decrypt', $baseEncPath, '--output', (Join-Path $negDir 'wrong-aad.dat'), '--key-file', $oldKeyPath, '--aad', 'assets/asset.dat:v2') -OutPath (Join-Path $negDir 'wrong-aad.dat'))
                        $negativeResults += (& $runNegative -CheckName 'old_key_on_rotated' -CliArgs @('assets', 'decrypt', $rotatedBasePath, '--output', (Join-Path $negDir 'old-on-rotated.dat'), '--key-file', $oldKeyPath, '--aad', $aad) -OutPath (Join-Path $negDir 'old-on-rotated.dat'))
                        $negativeResults += (& $runNegative -CheckName 'tampered_ciphertext' -CliArgs @('assets', 'decrypt', $tamperedPath, '--output', (Join-Path $negDir 'tampered.dat'), '--key-file', $oldKeyPath, '--aad', $aad) -OutPath (Join-Path $negDir 'tampered.dat'))
                        Write-JsonFile -Path (Join-Path $rawDir 'negative-checks.json') -Object ([ordered]@{ checks = @($negativeResults); timing = 'NOT MEASURED (fail-closed functional checks only)' })
                        foreach ($nc in $negativeResults) {
                            if (-not $nc.passed) { [void]$scenarioFailures.Add("asset-vault negative check failed: $($nc.name) exit=$($nc.exit_code) output_exists=$($nc.output_exists)") }
                        }
                        $setupObj = [ordered]@{
                            label = 'MEASURED'
                            asset_bytes = $assetBytes
                            asset_sha256 = $assetSha
                            expected_chunks = $expectedChunks
                            aad = $aad
                            old_key_id = $oldKeyId
                            new_key_id = $newKeyId
                            key_ids_differ = ($oldKeyId -ne $newKeyId)
                            keyring_entries = 2
                            keygen_exit_codes = @([int]$kgOld.ExitCode, [int]$kgNew.ExitCode)
                            asset_runs_per_operation = $assetRuns
                            setup_checks = @($setupChecks)
                            negative_checks = @($negativeResults)
                            timing_method = $assetTimingMethod
                            memory_measurement = $assetMemoryMeasurement
                            notes = @('Throwaway keys were generated in the temp work directory and deleted with it; raw evidence contains only public key_id values, SHA-256 digests and sizes, never key material or key paths.')
                        }
                        Write-JsonFile -Path (Join-Path $rawDir 'asset-setup.json') -Object $setupObj
                        $scenarioObj.details = [ordered]@{
                            asset_bytes = $assetBytes
                            asset_sha256 = $assetSha
                            old_key_id = $oldKeyId
                            new_key_id = $newKeyId
                            keyring_entries = 2
                            asset_runs_per_operation = $assetRuns
                            setup_checks = @($setupChecks)
                            negative_checks = @($negativeResults)
                            evidence = @('asset-setup.json', 'negative-checks.json')
                        }
                    } catch {
                        $assetFatal = Scrub-Text (Limit-Text $_.Exception.Message 400)
                    }
                    if ($assetFatal) {
                        [void]$scenarioFailures.Add("asset-vault failed: $assetFatal")
                        foreach ($vn in $assetVariantNames) {
                            $existing = $false
                            foreach ($vr in $variantResults) { if ($vr.name -eq $vn) { $existing = $true; break } }
                            if (-not $existing) {
                                Add-FailedVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -RawDir $rawDir -Name $vn -Role 'operation' -Message $assetFatal -ExpectedChecks 5
                            }
                        }
                    }
                }
            }

            'ai-statistics' {
                $scenarioObj.kind = 'ai-statistics'
                $scenarioObj.fixture = 'benchmarks/raw/js-protect-demo-large'
                $scenarioObj.reference_variant = 'js-protect-demo-large'
                $scenarioObj.expected_checks = 9
                $aiInput = Join-Path $script:Root 'benchmarks\raw\js-protect-demo-large'
                $aiScript = Join-Path $script:Root 'scripts\summarize-ai-runs.py'
                $aiRuns = $script:AiRuns
                if (-not (Test-Path -LiteralPath $aiInput) -or -not (Test-Path -LiteralPath $aiScript)) {
                    $skipReason = 'benchmarks/raw/js-protect-demo-large or scripts/summarize-ai-runs.py missing'
                } elseif (-not $hasPython) {
                    $skipReason = 'python not found on PATH'
                } else {
                    $script:UsedTools.python = $true
                    $script:UsedTools.ai_summarizer = $true
                    $scenarioObj.notes = @("Deterministic summarizer output is checked across all timed runs (min 2, default -Runs capped at 10; actual=$aiRuns); no provider/network calls are made. Timings are wall-clock Stopwatch measurements around each python subprocess (memory NOT MEASURED).")
                    [void]$commands.Add('python scripts/summarize-ai-runs.py --input benchmarks/raw/js-protect-demo-large --json <WORK>/ai-summary-N.json --markdown <WORK>/ai-summary-N.md')
                    $aiWork = Join-Path $script:WorkDir 'ai-statistics'
                    $aiTimingMethod = 'wall-clock ms via System.Diagnostics.Stopwatch around each python scripts/summarize-ai-runs.py subprocess (includes interpreter startup)'
                    $aiMemoryMeasurement = 'NOT MEASURED (summarizer timed via Stopwatch; no direct-child working-set sampler)'
                    $aiFatal = $null
                    try {
                        New-Item -ItemType Directory -Force -Path $aiWork | Out-Null
                    } catch { $aiFatal = Scrub-Text (Limit-Text $_.Exception.Message 400) }
                    if (-not $aiFatal) {
                        $aiRaw = @()
                        $aiPassedRuns = 0
                        $aiFailures = New-Object System.Collections.ArrayList
                        $aiCheckPass = @($true, $true, $true, $true, $true, $true, $true, $true, $true)
                        $aiFirstJsonPath = $null
                        $aiFirstMdPath = $null
                        $aiFirstJsonSha = $null
                        $aiFirstMdSha = $null
                        $aiFirstSummary = $null
                        for ($i = 0; $i -lt $aiRuns; $i++) {
                            $outJson = Join-Path $aiWork "ai-summary-$i.json"
                            $outMd = Join-Path $aiWork "ai-summary-$i.md"
                            $run = Invoke-TimedCapture -FilePath 'python' -Arguments @('scripts/summarize-ai-runs.py', '--input', 'benchmarks/raw/js-protect-demo-large', '--json', $outJson, '--markdown', $outMd) -WorkingDirectory $script:Root
                            $aiRaw += $run.ElapsedMs
                            if ($run.Result.ExitCode -eq 0) { $aiPassedRuns += 1 }
                            $jsonOk = (Test-Path -LiteralPath $outJson)
                            $mdOk = (Test-Path -LiteralPath $outMd)
                            if ($run.Result.ExitCode -ne 0 -or -not $jsonOk -or -not $mdOk) {
                                $aiCheckPass[0] = $false
                                [void]$aiFailures.Add("ai-summarizer run $i failed (exit=$($run.Result.ExitCode)): " + (Scrub-Text (Limit-Text $run.Result.Output 200)))
                            }
                            if ($jsonOk -and $mdOk) {
                                $jSha = Get-FileSha256 -Path $outJson
                                $mSha = Get-FileSha256 -Path $outMd
                                if ($i -eq 0) {
                                    $aiFirstJsonPath = $outJson
                                    $aiFirstMdPath = $outMd
                                    $aiFirstJsonSha = $jSha
                                    $aiFirstMdSha = $mSha
                                    try { $aiFirstSummary = (Read-Utf8 $outJson) | ConvertFrom-Json } catch { $aiFirstSummary = $null }
                                } else {
                                    if ($jSha -ne $aiFirstJsonSha -or $mSha -ne $aiFirstMdSha) { $aiCheckPass[1] = $false }
                                }
                            } else {
                                $aiCheckPass[1] = $false
                            }
                        }
                        if ($null -eq $aiFirstSummary) {
                            $aiCheckPass[2] = $false; $aiCheckPass[3] = $false; $aiCheckPass[4] = $false; $aiCheckPass[5] = $false; $aiCheckPass[6] = $false; $aiCheckPass[7] = $false; $aiCheckPass[8] = $false
                            [void]$aiFailures.Add('first summarizer JSON output missing or unparsable')
                        } else {
                            $ov = $aiFirstSummary.overall
                            $st = $aiFirstSummary.statistics
                            if ([int]$ov.runs -ne 12 -or [int]$ov.total_tasks -ne 48 -or [int]$ov.input_files -ne 30 -or [int]$ov.ignored_non_benchmark_files -ne 18 -or @($ov.skipped_files).Count -ne 0) { $aiCheckPass[2] = $false }
                            if ([int]$ov.passed -ne 27 -or [int]$ov.failed -ne 21) { $aiCheckPass[3] = $false }
                            if ([int]$ov.cases_total -ne 192 -or [int]$ov.cases_passed -ne 112 -or [int]$ov.cases_failed -ne 80) { $aiCheckPass[4] = $false }
                            $tci = $st.task_level.overall
                            if ([double]$tci.two_sided.lower -ne 0.411808 -or [double]$tci.two_sided.upper -ne 0.705199) { $aiCheckPass[5] = $false }
                            if ([double]$tci.one_sided.lower -ne 0.433983 -or [double]$tci.one_sided.upper -ne 0.684996) { $aiCheckPass[6] = $false }
                            $cci = $st.case_level.overall
                            if ([double]$cci.two_sided.lower -ne 0.510157 -or [double]$cci.two_sided.upper -ne 0.653895) { $aiCheckPass[7] = $false }
                            $req = @($st.required_trials_zero_success | ForEach-Object { [int]$_.required_trials })
                            if ($req.Count -ne 3 -or $req[0] -ne 29 -or $req[1] -ne 59 -or $req[2] -ne 299) { $aiCheckPass[8] = $false }
                        }
                        $aiPassedChecks = 0; foreach ($p in $aiCheckPass) { if ($p) { $aiPassedChecks += 1 } }
                        if (-not $aiCheckPass[1]) { [void]$aiFailures.Add('summarizer output is not deterministic across runs (JSON/Markdown SHA-256 differ)') }
                        for ($ci = 0; $ci -lt 9; $ci++) {
                            if (-not $aiCheckPass[$ci] -and $ci -ge 2) { [void]$aiFailures.Add("ai-statistics expected-value check failed: check index $ci") }
                        }
                        if ($aiFirstJsonPath -and (Test-Path -LiteralPath $aiFirstJsonPath)) {
                            Write-Utf8NoBom -Path (Join-Path $rawDir 'summary-js-protect-demo-large.json') -Text (Read-Utf8 $aiFirstJsonPath)
                        }
                        if ($aiFirstMdPath -and (Test-Path -LiteralPath $aiFirstMdPath)) {
                            Write-Utf8NoBom -Path (Join-Path $rawDir 'summary-js-protect-demo-large.md') -Text (Read-Utf8 $aiFirstMdPath)
                        }
                        $aiArtifactBytes = [int64]0
                        if ($aiFirstJsonPath -and (Test-Path -LiteralPath $aiFirstJsonPath)) { $aiArtifactBytes += [int64](Get-Item -LiteralPath $aiFirstJsonPath).Length }
                        if ($aiFirstMdPath -and (Test-Path -LiteralPath $aiFirstMdPath)) { $aiArtifactBytes += [int64](Get-Item -LiteralPath $aiFirstMdPath).Length }
                        $aiDetails = [ordered]@{
                            input = 'benchmarks/raw/js-protect-demo-large'
                            command = 'python scripts/summarize-ai-runs.py --input benchmarks/raw/js-protect-demo-large --json <out>.json --markdown <out>.md'
                            timing_method = $aiTimingMethod
                            input_files = $(if ($aiFirstSummary) { [int]$aiFirstSummary.overall.input_files } else { $null })
                            ignored_non_benchmark_files = $(if ($aiFirstSummary) { [int]$aiFirstSummary.overall.ignored_non_benchmark_files } else { $null })
                            skipped_files = $(if ($aiFirstSummary) { @($aiFirstSummary.overall.skipped_files).Count } else { $null })
                            summarizer_runs = $(if ($aiFirstSummary) { [int]$aiFirstSummary.overall.runs } else { $null })
                            total_tasks = $(if ($aiFirstSummary) { [int]$aiFirstSummary.overall.total_tasks } else { $null })
                            passed = $(if ($aiFirstSummary) { [int]$aiFirstSummary.overall.passed } else { $null })
                            failed = $(if ($aiFirstSummary) { [int]$aiFirstSummary.overall.failed } else { $null })
                            cases_total = $(if ($aiFirstSummary) { [int]$aiFirstSummary.overall.cases_total } else { $null })
                            cases_passed = $(if ($aiFirstSummary) { [int]$aiFirstSummary.overall.cases_passed } else { $null })
                            task_success_rate = $(if ($aiFirstSummary) { [double]$aiFirstSummary.overall.success_rate } else { $null })
                            case_success_rate = $(if ($aiFirstSummary) { [double]$aiFirstSummary.overall.case_success_rate } else { $null })
                        }
                        if ($aiFirstSummary) {
                            $st = $aiFirstSummary.statistics
                            $aiDetails['task_ci_two_sided'] = [ordered]@{ lower = [double]$st.task_level.overall.two_sided.lower; upper = [double]$st.task_level.overall.two_sided.upper }
                            $aiDetails['task_ci_one_sided'] = [ordered]@{ lower = [double]$st.task_level.overall.one_sided.lower; upper = [double]$st.task_level.overall.one_sided.upper }
                            $aiDetails['case_ci_two_sided'] = [ordered]@{ lower = [double]$st.case_level.overall.two_sided.lower; upper = [double]$st.case_level.overall.two_sided.upper }
                            $aiDetails['case_ci_one_sided'] = [ordered]@{ lower = [double]$st.case_level.overall.one_sided.lower; upper = [double]$st.case_level.overall.one_sided.upper }
                            $aiDetails['required_trials_zero_success'] = @($st.required_trials_zero_success | ForEach-Object { [ordered]@{ target_upper_bound = [double]$_.target_upper_bound; required_trials = [int]$_.required_trials } })
                        }
                        $aiDetails['json_sha256'] = $aiFirstJsonSha
                        $aiDetails['markdown_sha256'] = $aiFirstMdSha
                        $aiDetails['deterministic_across_runs'] = [bool]$aiCheckPass[1]
                        $aiDetails['timed_runs'] = $aiRuns
                        $aiDetails['functional_checks'] = $aiPassedChecks
                        $aiDetails['expected_checks'] = 9
                        $aiEvidence = [ordered]@{
                            functional = 'functional-js-protect-demo-large.txt'
                            timings = 'timings-js-protect-demo-large.json'
                            summary_json = 'summary-js-protect-demo-large.json'
                            summary_markdown = 'summary-js-protect-demo-large.md'
                        }
                        $aiCheckNames = @('exit_and_outputs', 'deterministic_hashes', 'runs_tasks_inputs', 'passed_failed', 'cases', 'task_ci_two_sided', 'task_ci_one_sided', 'case_ci_two_sided', 'required_trials')
                        $aiChecksArr = @()
                        for ($ci = 0; $ci -lt $aiCheckNames.Count; $ci++) { $aiChecksArr += [ordered]@{ name = $aiCheckNames[$ci]; passed = [bool]$aiCheckPass[$ci] } }
                        $aiDetails['checks'] = @($aiChecksArr)
                        $aiFunc = "operation=summarize-ai-runs.py (MEASURED): runs=$aiRuns exit0=$aiPassedRuns checks=$aiPassedChecks/9`ncheck_names: exit_and_outputs, deterministic_hashes, runs_tasks_inputs, passed_failed, cases, task_ci_two_sided, task_ci_one_sided, case_ci_two_sided, required_trials`ndeterministic_across_runs=$($aiCheckPass[1]); json_sha256=$aiFirstJsonSha; markdown_sha256=$aiFirstMdSha`n"
                        Write-Utf8NoBom -Path (Join-Path $rawDir 'functional-js-protect-demo-large.txt') -Text $aiFunc
                        $aiStats = Get-TimingStats -RawMs $aiRaw
                        $aiTimingObj = [ordered]@{
                            timing_method = $aiTimingMethod
                            runs = $aiStats.runs
                            raw_run_ms = @($aiStats.raw_run_ms)
                            min_ms = $aiStats.min_ms
                            median_ms = $aiStats.median_ms
                            max_ms = $aiStats.max_ms
                            passed_exit_code_runs = $aiPassedRuns
                            checks = @($aiChecksArr)
                            details = $aiDetails
                        }
                        Write-JsonFile -Path (Join-Path $rawDir 'timings-js-protect-demo-large.json') -Object $aiTimingObj
                        $aiSelfPassed = ($aiPassedChecks -eq 9 -and $aiFailures.Count -eq 0)
                        $aiVariant = New-MeasuredVariant -Name 'js-protect-demo-large' -Role 'baseline' -ArtifactFiles 2 -ArtifactBytes $aiArtifactBytes `
                            -SelfTestExitCode $(if ($aiPassedRuns -eq $aiRuns -and $aiFailures.Count -eq 0) { 0 } else { 1 }) -SelfTestChecks $aiPassedChecks -ExpectedChecks 9 `
                            -SelfTestPassed $aiSelfPassed -RawRunMs $aiRaw -PassedRuns $aiPassedRuns -FailedRuns ($aiRuns - $aiPassedRuns) `
                            -Scan $null -Details $aiDetails -Evidence $aiEvidence -Failures @($aiFailures) `
                            -CommandDisplay 'python scripts/summarize-ai-runs.py --input benchmarks/raw/js-protect-demo-large --json <WORK>/ai-summary-N.json --markdown <WORK>/ai-summary-N.md' `
                            -TimingMethod $aiTimingMethod -MemoryMeasurement $aiMemoryMeasurement
                        Add-MeasuredVariantOutcome -VariantResults $variantResults -ScenarioFailures $scenarioFailures -Variant $aiVariant
                        $scenarioObj.details = [ordered]@{
                            input = 'benchmarks/raw/js-protect-demo-large'
                            timed_runs = $aiRuns
                            deterministic_across_runs = [bool]$aiCheckPass[1]
                            json_sha256 = $aiFirstJsonSha
                            markdown_sha256 = $aiFirstMdSha
                            evidence = @('summary-js-protect-demo-large.json', 'summary-js-protect-demo-large.md', 'timings-js-protect-demo-large.json')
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
    if ($script:AdapterVersions.Contains('electron-fuses')) { $toolchains.electron_fuse_adapter = [string]$script:AdapterVersions['electron-fuses'] }
    if ($script:AdapterVersions.Contains('android-apk')) { $toolchains.android_apk_adapter = [string]$script:AdapterVersions['android-apk'] }
    if ($script:AdapterVersions.Contains('unreal-pak')) { $toolchains.unreal_pak_adapter = [string]$script:AdapterVersions['unreal-pak'] }
    if ($script:AdapterVersions.Contains('tauri-v2')) { $toolchains.tauri_v2_adapter = [string]$script:AdapterVersions['tauri-v2'] }
    if ($script:AdapterVersions.Contains('unity-il2cpp')) { $toolchains.unity_il2cpp_adapter = [string]$script:AdapterVersions['unity-il2cpp'] }
    if ($script:AdapterVersions.Contains('unity-assetbundle')) { $toolchains.unity_assetbundle_adapter = [string]$script:AdapterVersions['unity-assetbundle'] }
    if ($script:AdapterVersions.Contains('web-shield')) { $toolchains.web_shield_adapter = [string]$script:AdapterVersions['web-shield'] }
    if ($script:AdapterVersions.Contains('secure-architecture')) { $toolchains.secure_architecture_adapter = [string]$script:AdapterVersions['secure-architecture'] }
    if ($script:UsedTools.ai_summarizer) { $toolchains.ai_summarizer = 'summarize-ai-runs schema 1.0' }
    if ($script:UsedTools.asset_vault) { $toolchains.asset_vault = 'nrea assets streaming AES-256-GCM (keyring + rotate)' }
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
        schema_version = '1.1'
        suite = 'regression-benchmarks'
        label = 'MEASURED'
        generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        command = $commandLine
        runs_per_variant = $Runs
        run_overrides = [ordered]@{
            'asset-vault' = $script:AssetRuns
            'ai-statistics' = $script:AiRuns
        }
        nrea_build = $buildMode
        temp_cleanup = $(if ($tempCleanupOk) { 'ok' } else { 'failed' })
        toolchains = $toolchains
        totals = $totals
        scenarios = @($scenarioResults)
        partial_run = [bool]$isPartialRun
        dashboard = $(if ($isPartialRun) { $null } else { 'benchmarks/results/regression-benchmarks-dashboard.html' })
        notes = @(
            'MEASURED values come from actual runs on this machine; wall-clock timings vary with machine load and are dominated by runtime startup (Node, Python, .NET) on these small fixtures.',
            'Peak memory is the maximum working-set/RSS sampled every 5 ms by nrea benchmark during the functional runs; spikes shorter than the sampling interval may be missed. Memory is NOT MEASURED when no command was provided.',
            'Functional checks and scan findings are deterministic; timing and memory are single-machine samples, not a speedup or penalty claim.',
            'nrea protect copies runtime files byte-identically and writes a manifest unless files are removed; js-terser/js-obfuscator variants rewrite app.js via nrea harden.',
            'The python protected tree has no runnable entry point because nrea protect removes .py source files (including app.py); its functional/runtime/memory result is NOT MEASURED rather than a pass.',
            'electron-fuses, android-dex, unreal-iostore, tauri-v2, unity-il2cpp and unity-assetbundle scan synthetic first-party fixture artifacts/controls with the experimental optional Node adapters; adapter gate exit codes and findings counts are asserted as functional checks and timings use nrea benchmark (wall-clock + 5 ms working-set sampling).',
            'tauri-v2 scans synthetic insecure/hardened Tauri v2 source/release trees; unity-il2cpp scans synthetic clean/leaky IL2CPP metadata trees plus a temp-generated corrupt-magic metadata control that must fail closed (NREA-IL2CPP-004). These are metadata/static heuristic adapter scans only, not real Tauri or Unity runtime/IL2CPP builds.',
            'unity-assetbundle scans the synthetic 6-bundle UnityFS fixture directory plus single pricing-uncompressed and lz4-compressed-info placeholder bundles; LZ4/LZMA placeholders are not real streams, the adapter does bounded metadata parsing with pure-JS LZ4/LZ4HC blocks-info decompression, data blocks are never read/decompressed/decrypted and fixtures are never rewritten. Findings/gate exits are deterministic; timings are single-machine samples.',
            'web-shield scans the synthetic web release fixture (plus a temp-generated clean control release and the fixture minified single bundle); secure-architecture scans the synthetic insecure/secure source trees. Both are experimental static heuristic Node adapters; adapter gate exits, findings totals and rule counts are asserted on both gate and benchmark reports.',
            'asset-vault encrypt/decrypt/keyring/rotate timings are wall-clock Stopwatch measurements around each nrea assets subprocess (memory NOT MEASURED); throwaway keys live only in the removed temp work directory and raw evidence contains only public key_id values, SHA-256 digests and sizes.',
            'ai-statistics runs the deterministic scripts/summarize-ai-runs.py on existing local raw JSON only (no provider/network calls); output hashes are compared across timed runs (min 2, default -Runs capped at 10); timing is wall-clock Stopwatch, memory NOT MEASURED.',
            'asset-vault is capped at 5 runs per operation and ai-statistics at 10 timed runs (minimum 2); other scenarios use -Runs (see run_overrides).',
            $(if ($isPartialRun) { 'Partial -Scenario run: only the selected scenario raw directories were replaced; summary.json and benchmarks/results/regression-benchmarks-dashboard.html were left unchanged; this partial summary is written to benchmarks/raw/regression-benchmarks/summary.partial.json.' } else { 'Full run: all scenario raw directories were regenerated and summary.json plus the dashboard were rewritten.' }),
            'No paid LLM calls or network services are used by this suite.'
        )
    }

    $summaryPath = Join-Path $rawRoot $(if ($isPartialRun) { 'summary.partial.json' } else { 'summary.json' })
    Write-Utf8NoBom -Path $summaryPath -Text (($summary | ConvertTo-Json -Depth 14) + "`n")

    # Scrub and validate raw evidence (json/txt): full run checks everything; partial run
    # checks only the selected scenario directories plus summary.partial.json.
    if ($isPartialRun) {
        $hygieneList = New-Object System.Collections.ArrayList
        foreach ($scName in $selected) {
            $scDir = Join-Path $rawRoot $scName
            if (Test-Path -LiteralPath $scDir) {
                foreach ($f in @(Get-ChildItem -LiteralPath $scDir -Recurse -File)) { [void]$hygieneList.Add($f) }
            }
        }
        [void]$hygieneList.Add((Get-Item -LiteralPath $summaryPath))
        $hygieneFiles = @($hygieneList)
    } else {
        $hygieneFiles = @(Get-ChildItem -LiteralPath $rawRoot -Recurse -File)
    }
    foreach ($file in $hygieneFiles) {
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
    foreach ($file in $hygieneFiles) {
        if ($file.Extension -in @('.json', '.txt')) {
            Assert-Hygiene -Path $file.FullName -Label ("raw evidence " + $file.Directory.Name + '/' + $file.Name)
        }
    }

    # -----------------------------------------------------------------------
    # Dashboard: nrea report for a representative scenario + suite summary table.
    # Partial runs never touch summary.json or the dashboard.
    # -----------------------------------------------------------------------
    if ($isPartialRun) {
        Write-Host '== partial run: summary.json and dashboard left unchanged =='
    } else {
    Write-Host '== rendering dashboard =='
    $repScenario = $null
    $repRef = $null
    foreach ($sc in $scenarioResults) {
        if ($sc.status -eq 'SKIP') { continue }
        if ($sc.kind -ne 'fixture-protection') { continue }
        if ($sc.reference_variant) {
            $candidate = Join-Path (Join-Path $rawRoot $sc.name) ("scan-$($sc.reference_variant).json")
            if (Test-Path -LiteralPath $candidate) {
                $repScenario = $sc
                $repRef = $sc.reference_variant
                break
            }
        }
    }
    $repVariant = $null
    $repScenarioLabel = '(none selected)'
    $repRefLabel = 'n/a'
    if ($null -eq $repScenario) {
        Write-Host '== no fixture-protection scenario with a baseline scan selected; writing summary-only dashboard =='
        $minimalHtml = '<!DOCTYPE html><html><head><meta charset="utf-8"><title>NREA regression benchmarks</title></head><body><h1>NREA regression benchmarks</h1><p>No fixture-protection scenario with a baseline scan was selected; the generated suite summary is below.</p></body></html>'
        Write-Utf8NoBom -Path $dashboard -Text ($minimalHtml + "`n")
    } else {
        $repScenarioLabel = [string]$repScenario.name
        $repRefLabel = [string]$repRef
        $repRaw = Join-Path $rawRoot $repScenario.name
        $repInput = Join-Path $repRaw ("scan-$repRef.json")
        $reportArgs = @('report', '--input', $repInput, '--format', 'html', '--output', $dashboard)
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
    }

    $summaryFresh = (Read-Utf8 $summaryPath) | ConvertFrom-Json
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<!-- regression-benchmarks-summary:start -->')
    [void]$sb.AppendLine('<section id="regression-benchmarks-summary" style="margin:24px;padding:16px;border:1px solid #cbd5e1;border-radius:8px;font-family:system-ui,sans-serif;color:#0f172a;">')
    [void]$sb.AppendLine('<h2 style="margin-top:0;">Regression benchmark suite summary</h2>')
    [void]$sb.AppendLine('<p style="font-size:13px;color:#334155;">This table is generated by <code>scripts/regression-benchmarks.ps1</code> from <code>benchmarks/raw/regression-benchmarks/summary.json</code>; the NREA report above is the <code>nrea report</code> rendering for the representative scenario <strong>' + (ConvertTo-HtmlText $repScenarioLabel) + '</strong> (reference variant <code>' + (ConvertTo-HtmlText $repRefLabel) + '</code>, comparison variant <code>' + (ConvertTo-HtmlText $(if ($null -ne $repVariant) { $repVariant.name } else { 'none' })) + '</code>). Labels: MEASURED = observed run; NOT MEASURED = not measurable with the current command/artifact. Adapter scenarios scan synthetic fixtures/controls; asset and AI scenarios use Stopwatch wall-clock timing with memory NOT MEASURED.</p>')
    [void]$sb.AppendLine('<p style="font-size:13px;color:#334155;">Runs per variant: <strong>' + [int]$summaryFresh.runs_per_variant + '</strong> (asset-vault: ' + [int]$summaryFresh.run_overrides.'asset-vault' + ', ai-statistics: ' + [int]$summaryFresh.run_overrides.'ai-statistics' + '). Generated (UTC): ' + (ConvertTo-HtmlText $summaryFresh.generated_utc) + '. Scenarios executed: ' + [int]$summaryFresh.totals.scenarios_executed + ', skipped: ' + [int]$summaryFresh.totals.scenarios_skipped + ', failed: ' + [int]$summaryFresh.totals.scenarios_failed + '.</p>')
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
    $detailRowCount = 0
    $detailRows = New-Object System.Collections.ArrayList
    foreach ($sc in @($summaryFresh.scenarios)) {
        foreach ($v in @($sc.variants)) {
            if ($null -eq $v.details) { continue }
            $detailParts = @()
            foreach ($prop in $v.details.PSObject.Properties) {
                if ($prop.Name -in @('checks', 'timing_method')) { continue }
                $val = $prop.Value
                if ($null -eq $val) {
                    $valText = 'null'
                } elseif ($val -is [string] -or $val -is [ValueType]) {
                    $valText = [string]$val
                } else {
                    $valText = ($val | ConvertTo-Json -Compress -Depth 6)
                }
                $detailParts += ($prop.Name + '=' + $valText)
            }
            $checkProp = $v.details.PSObject.Properties['checks']
            if ($null -ne $checkProp -and $null -ne $checkProp.Value) {
                $carr = @($checkProp.Value)
                $cp = @($carr | Where-Object { $_.passed }).Count
                $detailParts += ('checks=' + [string]$cp + '/' + [string]$carr.Count)
            }
            $detailText = ($detailParts -join '; ')
            [void]$detailRows.Add('<tr><td style="border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $sc.name) + '</td><td style="border:1px solid #cbd5e1;padding:4px 6px;">' + (ConvertTo-HtmlText $v.name) + '</td><td style="border:1px solid #cbd5e1;padding:4px 6px;word-break:break-word;">' + (ConvertTo-HtmlText $detailText) + '</td></tr>')
            $detailRowCount += 1
        }
    }
    if ($detailRowCount -gt 0) {
        [void]$sb.AppendLine('<h3 style="margin-top:16px;">Adapter / cycle-8 / cycle-10 / cycle-13 scenario details (adapter gates/findings, asset-vault SHA/keyring/rotation, AI statistics CIs/determinism)</h3>')
        [void]$sb.AppendLine('<table style="border-collapse:collapse;width:100%;font-size:12px;"><thead><tr><th style="text-align:left;border:1px solid #cbd5e1;padding:4px 6px;">Scenario</th><th style="text-align:left;border:1px solid #cbd5e1;padding:4px 6px;">Variant</th><th style="text-align:left;border:1px solid #cbd5e1;padding:4px 6px;">Details (MEASURED unless labelled)</th></tr></thead><tbody>')
        foreach ($rowHtml in $detailRows) { [void]$sb.AppendLine($rowHtml) }
        [void]$sb.AppendLine('</tbody></table>')
    }
    [void]$sb.AppendLine('<p style="font-size:12px;color:#475569;">Findings before = scan total of the reference variant (baseline artifact); findings after = scan total of each variant artifact. Honest limitations: single machine/load; small synthetic fixtures; Node/Python/.NET startup dominates wall-clock; memory sampling interval is 5 ms; asset-vault and ai-statistics memory is NOT MEASURED; see <code>docs/regression-benchmarks.md</code>.</p>')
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
    }

    # -----------------------------------------------------------------------
    # Console summary table
    # -----------------------------------------------------------------------
    Write-Host ''
    Write-Host ("== regression benchmark summary (runs per variant: {0}; asset-vault: {1}; ai-statistics: {2}) ==" -f $Runs, $script:AssetRuns, $script:AiRuns)
    $fmt = "{0,-19} {1,-22} {2,-5} {3,-22} {4,-13} {5,-11} {6,-13} {7,-14} {8,-9} {9,-9} {10,-6}"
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
            if ($null -ne $v.details) {
                $carr = @($v.details.checks)
                $cp = @($carr | Where-Object { $_.passed }).Count
                if ($sc.kind -eq 'adapter-scan') {
                    Write-Host ("  detail {0}/{1}: adapter={2} {3} gate_exit={4} expected_exit={5} findings_expected={6} benchmark_report_findings={7} checks={8}/{9}" -f $sc.name, $v.name, $v.details.adapter_tool, $v.details.adapter_version, $v.details.gate_exit, $v.details.expected_gate_exit, $v.details.expected_findings_total, $v.details.benchmark_report_findings_total, $cp, $carr.Count)
                } elseif ($sc.kind -eq 'asset-crypto') {
                    Write-Host ("  detail {0}/{1}: operation={2} checks={3}/{4} sha256={5} envelope_bytes={6} chunks={7} memory=NOT MEASURED (Stopwatch wall-clock)" -f $sc.name, $v.name, $v.details.operation, $cp, $carr.Count, $v.details.plaintext_sha256, $v.details.envelope_bytes, $v.details.chunks)
                } elseif ($sc.kind -eq 'ai-statistics') {
                    Write-Host ("  detail {0}/{1}: input={2} summarizer_runs={3} tasks={4} passed={5} cases={6}/{7} task_ci=[{8},{9}] case_ci=[{10},{11}] deterministic={12} json_sha256={13}" -f $sc.name, $v.name, $v.details.input, $v.details.summarizer_runs, $v.details.total_tasks, $v.details.passed, $v.details.cases_passed, $v.details.cases_total, $v.details.task_ci_two_sided.lower, $v.details.task_ci_two_sided.upper, $v.details.case_ci_two_sided.lower, $v.details.case_ci_two_sided.upper, $v.details.deterministic_across_runs, $v.details.json_sha256)
                }
            }
            if ($v.status -eq 'FAIL') {
                foreach ($f in @($v.failures)) { Write-Host ("  FAIL {0}/{1}: {2}" -f $sc.name, $v.name, $f) }
            }
        }
        if ($null -ne $sc.fixture_self_test) {
            if ($null -ne $sc.fixture_self_test.PSObject.Properties['skipped'] -and $sc.fixture_self_test.skipped) {
                Write-Host ("  fixture self-test SKIP {0}: {1}" -f $sc.name, $sc.fixture_self_test.reason)
            } else {
                Write-Host ("  fixture self-test {0}: exit={1} pass={2}/{3} status={4}" -f $sc.name, $sc.fixture_self_test.exit_code, $sc.fixture_self_test.passed_tests, $sc.fixture_self_test.expected_tests, $(if ($sc.fixture_self_test.passed) { 'PASS' } else { 'FAIL' }))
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
    if ($isPartialRun) {
        Write-Host ("partial summary: benchmarks/raw/regression-benchmarks/summary.partial.json")
        Write-Host ("dashboard:       unchanged (partial -Scenario run)")
    } else {
        Write-Host ("raw evidence: benchmarks/raw/regression-benchmarks/summary.json")
        Write-Host ("dashboard:    benchmarks/results/regression-benchmarks-dashboard.html")
    }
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
