# End-to-end tests for NREA application-side manifest verifiers (JavaScript, .NET, Java, Python).
#
# Uses (or builds, with lock retries, into the existing target/ directory) the release nrea
# binary, generates throwaway keys and signed fixtures in a temp directory, runs the existing
# and new verifier test suites plus a cross-language CLI matrix, writes sanitized evidence
# under benchmarks/raw/sdk-verifiers/, asserts evidence path/secret hygiene, and cleans up.
#
# Usage: powershell -ExecutionPolicy Bypass -File scripts/verifier-sdk-tests.ps1 [-Build]
param(
    [switch]$Build
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = (Resolve-Path (Join-Path $scriptDir "..")).Path
$exeName = if ($IsWindows -or $env:OS -eq "Windows_NT") { "nrea.exe" } else { "nrea" }
$nrea = if ($env:NREA_BIN) { $env:NREA_BIN } else { Join-Path $repoRoot "target\release\$exeName" }
$evidenceDir = Join-Path $repoRoot "benchmarks\raw\sdk-verifiers"
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("nrea-sdk-verify-" + [guid]::NewGuid().ToString("N"))
$logDir = Join-Path $tmp "logs"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Quote-Arg {
    param([string]$a)
    if ($null -eq $a -or $a.Length -eq 0) { return '""' }
    if ($a -notmatch '[\s"]') { return $a }
    $s = $a -replace '(\\*)"', '$1$1\"'
    $s = $s -replace '(\\+)$', '$1$1'
    return '"' + $s + '"'
}

function Invoke-Tool {
    param(
        [string]$Exe,
        [string[]]$ArgList = @(),
        [hashtable]$EnvVars = @{},
        [string]$WorkDir = $repoRoot,
        [string]$LogPrefix
    )
    $saved = @{}
    foreach ($k in $EnvVars.Keys) {
        $saved[$k] = [Environment]::GetEnvironmentVariable($k, "Process")
        [Environment]::SetEnvironmentVariable($k, [string]$EnvVars[$k], "Process")
    }
    try {
        $argString = ($ArgList | ForEach-Object { Quote-Arg $_ }) -join ' '
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $Exe
        $psi.Arguments = $argString
        $psi.WorkingDirectory = $WorkDir
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        $null = $proc.Start()
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        $proc.WaitForExit()
        $stdout = $outTask.Result
        $stderr = $errTask.Result
        $code = $proc.ExitCode
        $proc.Dispose()
    }
    finally {
        foreach ($k in $saved.Keys) {
            [Environment]::SetEnvironmentVariable($k, $saved[$k], "Process")
        }
    }
    return [PSCustomObject]@{ ExitCode = $code; StdOut = $stdout; StdErr = $stderr }
}

function Get-ExePath {
    param([string]$Name)
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($null -eq $cmd) { return $null }
    return $cmd.Source
}

function Sanitize-Text {
    param([string]$Text)
    if ($null -eq $Text) { return "" }
    $s = $Text
    $variants = @()
    foreach ($p in @($tmp, $repoRoot, $env:TEMP, $env:TMP, $env:USERPROFILE)) {
        if ($p) {
            $trimmed = $p.TrimEnd('\', '/')
            if ($trimmed.Length -gt 2) {
                $variants += $trimmed
                $variants += ($trimmed -replace '\\', '/')
            }
        }
    }
    $variants = $variants | Sort-Object -Property Length -Descending -Unique
    foreach ($v in $variants) {
        $replacement = if ($v -match '(?i)(AppData|Temp|Users)') { "<path>" } else { "<path>" }
        $s = [regex]::Replace($s, [regex]::Escape($v), $replacement, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }
    $s = [regex]::Replace($s, '(?i)(?:<path>|[A-Za-z]:)?[\\/]+AppData[\\/]+Local[\\/]+Temp[\\/]+[^\s"''<>]+', '<tmp>')
    $s = [regex]::Replace($s, '(?i)[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s"''<>]+', '<home>')
    $s = [regex]::Replace($s, '(?i)(?:/home/|/Users/)[^/\s"''<>]+', '<home>')
    $s = [regex]::Replace($s, '(?i)\b[0-9a-f]{64,}\b', '<hex>')
    $s = $s -replace "`r`n", "`n"
    return $s
}

function Assert-Hygiene {
    param([string]$Text, [string]$Label)
    $checks = @(
        @('Windows user path', '(?i)[A-Za-z]:[\\/]+Users[\\/]+'),
        @('Windows temp profile path', '(?i)AppData[\\/]+Local[\\/]+Temp'),
        @('POSIX user home path', '(?i)(?:/home/|/Users/)[^/\s"''<>]+'),
        @('private key block', '(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----'),
        @('private_key field', '(?i)"?private_key"?\s*[:=]'),
        @('long hex key/hash', '(?i)\b[0-9a-f]{64,}\b')
    )
    foreach ($c in $checks) {
        if ([regex]::IsMatch($Text, $c[1])) {
            throw "evidence hygiene check failed for $Label ($($c[0]))"
        }
    }
    if ($env:USERNAME -and $env:USERNAME.Length -ge 4) {
        $u = [regex]::Escape($env:USERNAME)
        if ([regex]::IsMatch($Text, "(?i)\b$u\b")) {
            throw "evidence hygiene check failed for $Label (username)"
        }
    }
}

function Write-EvidenceFile {
    param([string]$Name, [string]$Text)
    $sanitized = Sanitize-Text $Text
    Assert-Hygiene $sanitized $Name
    [IO.File]::WriteAllText((Join-Path $evidenceDir $Name), $sanitized, $utf8NoBom)
    return $sanitized
}

$suiteResults = @()
$crossCheck = @()
$startedAll = Get-Date

try {
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    New-Item -ItemType Directory -Path $evidenceDir -Force | Out-Null

    # 1. Ensure the release nrea binary exists (use existing target/, never a new target dir).
    if ($Build -or -not (Test-Path $nrea)) {
        $cargo = Get-ExePath "cargo"
        if (-not $cargo) { throw "cargo not found and release nrea binary missing at $nrea" }
        $buildOk = $false
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            $res = Invoke-Tool -Exe $cargo -ArgList @("build", "--release", "-p", "nrea-cli") -LogPrefix (Join-Path $logDir "cargo-build-$attempt")
            if ($res.ExitCode -eq 0) { $buildOk = $true; break }
            if ($res.StdErr -match '(?i)blocking waiting for file lock|would block') {
                Start-Sleep -Seconds 5
                continue
            }
            throw "cargo build --release -p nrea-cli failed with exit $($res.ExitCode): $($res.StdErr)"
        }
        if (-not $buildOk) { throw "cargo build did not succeed after lock retries" }
    }
    if (-not (Test-Path $nrea)) { throw "release nrea binary not found at $nrea" }

    # 2. Toolchain versions (captured for evidence, sanitized).
    $javaExe = Get-ExePath "java"
    $javacExe = Get-ExePath "javac"
    $pythonExe = Get-ExePath "python"
    $nodeExe = Get-ExePath "node"
    $dotnetExe = Get-ExePath "dotnet"
    if (-not $javaExe -or -not $javacExe) { throw "java/javac not found on PATH" }
    if (-not $pythonExe) { throw "python not found on PATH" }
    if (-not $nodeExe) { throw "node not found on PATH" }

    $verNrea = (Invoke-Tool -Exe $nrea -ArgList @("--version") -LogPrefix (Join-Path $logDir "ver-nrea")).StdOut.Trim()
    $javaVerRes = Invoke-Tool -Exe $javaExe -ArgList @("-version") -LogPrefix (Join-Path $logDir "ver-java")
    $verJava = (($javaVerRes.StdErr + "`n" + $javaVerRes.StdOut) -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 1).Trim()
    $verJavac = ((Invoke-Tool -Exe $javacExe -ArgList @("-version") -LogPrefix (Join-Path $logDir "ver-javac")).StdOut + " " + (Invoke-Tool -Exe $javacExe -ArgList @("-version") -LogPrefix (Join-Path $logDir "ver-javac2")).StdErr).Trim()
    $verPython = (Invoke-Tool -Exe $pythonExe -ArgList @("--version") -LogPrefix (Join-Path $logDir "ver-python")).StdOut.Trim()
    $cryptoRes = Invoke-Tool -Exe $pythonExe -ArgList @("-c", "import cryptography; print(cryptography.__version__)") -LogPrefix (Join-Path $logDir "ver-cryptography")
    $verCryptography = if ($cryptoRes.ExitCode -eq 0) { $cryptoRes.StdOut.Trim() } else { "not installed" }
    $verNode = (Invoke-Tool -Exe $nodeExe -ArgList @("--version") -LogPrefix (Join-Path $logDir "ver-node")).StdOut.Trim()
    $verDotnet = if ($dotnetExe) { (Invoke-Tool -Exe $dotnetExe -ArgList @("--version") -LogPrefix (Join-Path $logDir "ver-dotnet")).StdOut.Trim() } else { "not installed" }
    $osVersion = [Environment]::OSVersion.VersionString

    # 3. Shared throwaway key + signed fixture for cross-language CLI checks.
    $sharedSrc = Join-Path $tmp "shared-src"
    $sharedNested = Join-Path $sharedSrc "nested"
    New-Item -ItemType Directory -Path $sharedNested -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $sharedSrc "app.txt"), "hello nrea`n", $utf8NoBom)
    [IO.File]::WriteAllBytes((Join-Path $sharedNested "data.bin"), [byte[]](0, 1, 2, 3, 250, 251))
    $sharedKey = Join-Path $tmp "shared-key.json"
    $sharedPub = Join-Path $tmp "shared-pub.json"
    $sharedArtifact = Join-Path $tmp "shared-artifact"
    $r = Invoke-Tool -Exe $nrea -ArgList @("keygen", "--out", $sharedKey, "--public-out", $sharedPub) -LogPrefix (Join-Path $logDir "shared-keygen")
    if ($r.ExitCode -ne 0) { throw "shared keygen failed: $($r.StdErr)" }
    $sharedPubHex = (Get-Content $sharedPub -Raw | ConvertFrom-Json).public_key
    $r = Invoke-Tool -Exe $nrea -ArgList @("protect", $sharedSrc, "--output", $sharedArtifact, "--sign-key", $sharedKey) -LogPrefix (Join-Path $logDir "shared-protect")
    if ($r.ExitCode -ne 0) { throw "shared protect failed: $($r.StdErr)" }
    $sharedTampered = Join-Path $tmp "shared-tampered"
    Copy-Item -Recurse -Path $sharedArtifact -Destination $sharedTampered
    [IO.File]::AppendAllText((Join-Path $sharedTampered "app.txt"), "tampered")

    # 4. JavaScript existing verifier test suite.
    $t0 = Get-Date
    $jsRes = Invoke-Tool -Exe $nodeExe -ArgList @("--test", "--test-reporter=tap", "integrations/javascript/verify-manifest.test.mjs") -EnvVars @{ NREA_BIN = $nrea } -LogPrefix (Join-Path $logDir "js-suite")
    $jsDur = [math]::Round(((Get-Date) - $t0).TotalSeconds, 2)
    $jsText = $jsRes.StdOut + "`n" + $jsRes.StdErr
    $jsPassed = 0; $jsFailed = 0
    if ($jsText -match '(?m)^# pass (\d+)') { $jsPassed = [int]$Matches[1] }
    if ($jsText -match '(?m)^# fail (\d+)') { $jsFailed = [int]$Matches[1] }
    $jsStatus = if ($jsRes.ExitCode -eq 0) { "PASS" } else { "FAIL" }
    Write-EvidenceFile -Name "javascript.log" -Text $jsText | Out-Null
    $suiteResults += [PSCustomObject]@{ name = "javascript-existing"; status = $jsStatus; exit_code = $jsRes.ExitCode; passed = $jsPassed; failed = $jsFailed; duration_seconds = $jsDur; log_file = "javascript.log" }

    # 5. .NET existing demo smoke test (skipped when dotnet is absent).
    $t0 = Get-Date
    if ($dotnetExe) {
        $dotnetRes = Invoke-Tool -Exe "powershell" -ArgList @("-ExecutionPolicy", "Bypass", "-File", "integrations/dotnet/NreaVerifierDemo/test-demo.ps1") -EnvVars @{ NREA_BIN = $nrea; DOTNET_CLI_TELEMETRY_OPTOUT = "1"; DOTNET_NOLOGO = "1"; MSBUILDDISABLENODEREUSE = "1"; UseSharedCompilation = "false" } -LogPrefix (Join-Path $logDir "dotnet-suite")
        $dotnetText = $dotnetRes.StdOut + "`n" + $dotnetRes.StdErr
        $dotnetPassed = ([regex]::Matches($dotnetText, '(?m)^PASS:')).Count
        $dotnetFailed = ([regex]::Matches($dotnetText, '(?m)^FAIL')).Count
        $dotnetStatus = if ($dotnetRes.ExitCode -eq 0) { "PASS" } else { "FAIL" }
        $dotnetExit = $dotnetRes.ExitCode
    }
    else {
        $dotnetText = "SKIPPED: dotnet SDK not found on PATH`n"
        $dotnetPassed = 0; $dotnetFailed = 0; $dotnetStatus = "SKIPPED"; $dotnetExit = 0
    }
    $dotnetDur = [math]::Round(((Get-Date) - $t0).TotalSeconds, 2)
    Write-EvidenceFile -Name "dotnet.log" -Text $dotnetText | Out-Null
    $suiteResults += [PSCustomObject]@{ name = "dotnet-existing"; status = $dotnetStatus; exit_code = $dotnetExit; passed = $dotnetPassed; failed = $dotnetFailed; duration_seconds = $dotnetDur; log_file = "dotnet.log" }

    # 5b. .NET verifier self-test (canonical manifest bytes, real nrea output, Ed25519 callback via test verifier).
    $t0 = Get-Date
    if ($dotnetExe) {
        $selfTestProject = "integrations/dotnet/NreaVerifierSelfTest/NreaVerifierSelfTest.csproj"
        $selfTestRes = Invoke-Tool -Exe $dotnetExe -ArgList @("run", "--project", $selfTestProject, "-c", "Release", "--", $nrea) -EnvVars @{ NREA_BIN = $nrea; DOTNET_CLI_TELEMETRY_OPTOUT = "1"; DOTNET_NOLOGO = "1"; MSBUILDDISABLENODEREUSE = "1"; UseSharedCompilation = "false" } -LogPrefix (Join-Path $logDir "dotnet-selftest")
        $selfTestText = $selfTestRes.StdOut + "`n" + $selfTestRes.StdErr
        $selfTestPassed = ([regex]::Matches($selfTestText, '(?m)^PASS:')).Count
        $selfTestFailed = ([regex]::Matches($selfTestText, '(?m)^FAIL')).Count
        $selfTestStatus = if ($selfTestRes.ExitCode -eq 0) { "PASS" } else { "FAIL" }
        $selfTestExit = $selfTestRes.ExitCode
    }
    else {
        $selfTestText = "SKIPPED: dotnet SDK not found on PATH`n"
        $selfTestPassed = 0; $selfTestFailed = 0; $selfTestStatus = "SKIPPED"; $selfTestExit = 0
    }
    $selfTestDur = [math]::Round(((Get-Date) - $t0).TotalSeconds, 2)
    Write-EvidenceFile -Name "dotnet-selftest.log" -Text $selfTestText | Out-Null
    $suiteResults += [PSCustomObject]@{ name = "dotnet-selftest"; status = $selfTestStatus; exit_code = $selfTestExit; passed = $selfTestPassed; failed = $selfTestFailed; duration_seconds = $selfTestDur; log_file = "dotnet-selftest.log" }

    # 6. Java verifier: compile into temp, run self-test.
    $t0 = Get-Date
    $javaClasses = Join-Path $tmp "java-classes"
    New-Item -ItemType Directory -Path $javaClasses -Force | Out-Null
    $javaVerifier = Join-Path $repoRoot "integrations\java\NreaManifestVerifier.java"
    $javaSelfTest = Join-Path $repoRoot "integrations\java\NreaVerifierSelfTest.java"
    $javacRes = Invoke-Tool -Exe $javacExe -ArgList @("-Xlint:all", "-d", $javaClasses, $javaVerifier, $javaSelfTest) -LogPrefix (Join-Path $logDir "java-compile")
    if ($javacRes.ExitCode -eq 0) {
        $javaRes = Invoke-Tool -Exe $javaExe -ArgList @("-Dnrea.verifier.source=$javaVerifier", "-cp", $javaClasses, "NreaVerifierSelfTest", $nrea) -EnvVars @{ NREA_BIN = $nrea } -LogPrefix (Join-Path $logDir "java-suite")
        $javaText = $javaRes.StdOut + "`n" + $javaRes.StdErr
        $javaExit = $javaRes.ExitCode
    }
    else {
        $javaText = $javacRes.StdOut + "`n" + $javacRes.StdErr
        $javaExit = $javacRes.ExitCode
    }
    $javaDur = [math]::Round(((Get-Date) - $t0).TotalSeconds, 2)
    $javaPassed = 0; $javaFailed = 0
    if ($javaText -match 'SUMMARY: (\d+) passed, (\d+) failed') {
        $javaPassed = [int]$Matches[1]; $javaFailed = [int]$Matches[2]
    }
    else {
        $javaPassed = ([regex]::Matches($javaText, '(?m)^PASS:')).Count
        $javaFailed = ([regex]::Matches($javaText, '(?m)^FAIL')).Count
    }
    $javaStatus = if ($javaExit -eq 0) { "PASS" } else { "FAIL" }
    Write-EvidenceFile -Name "java.log" -Text $javaText | Out-Null
    $suiteResults += [PSCustomObject]@{ name = "java-new"; status = $javaStatus; exit_code = $javaExit; passed = $javaPassed; failed = $javaFailed; duration_seconds = $javaDur; log_file = "java.log" }

    # 7. Python verifier test suite (unittest).
    $t0 = Get-Date
    $pyRes = Invoke-Tool -Exe $pythonExe -ArgList @("-m", "unittest", "-v", "integrations/python-verifier/test_verify_manifest.py") -EnvVars @{ NREA_BIN = $nrea } -LogPrefix (Join-Path $logDir "python-suite")
    $pyDur = [math]::Round(((Get-Date) - $t0).TotalSeconds, 2)
    $pyText = $pyRes.StdOut + "`n" + $pyRes.StdErr
    $pyTotal = 0; $pyPassed = 0; $pyFailed = 0
    if ($pyText -match 'Ran (\d+) tests?') { $pyTotal = [int]$Matches[1] }
    if ($pyText -match '(?m)^OK') {
        $pyPassed = $pyTotal; $pyFailed = 0
    }
    else {
        $f = 0; $e = 0
        if ($pyText -match 'failures=(\d+)') { $f = [int]$Matches[1] }
        if ($pyText -match 'errors=(\d+)') { $e = [int]$Matches[1] }
        $pyFailed = $f + $e
        $pyPassed = [math]::Max(0, $pyTotal - $pyFailed)
    }
    $pyStatus = if ($pyRes.ExitCode -eq 0) { "PASS" } else { "FAIL" }
    Write-EvidenceFile -Name "python.log" -Text $pyText | Out-Null
    $suiteResults += [PSCustomObject]@{ name = "python-new"; status = $pyStatus; exit_code = $pyRes.ExitCode; passed = $pyPassed; failed = $pyFailed; duration_seconds = $pyDur; log_file = "python.log" }

    # 8. Cross-language CLI matrix on the shared signed fixture (valid + tampered).
    $crossLines = New-Object System.Collections.Generic.List[string]
    $crossLines.Add("Cross-language CLI matrix on shared signed fixture (throwaway key)")
    $crossLines.Add("verifiers: javascript (node), java (JDK 21), python (cryptography)")
    $matrix = @(
        @{ name = "javascript"; valid_args = @("integrations/javascript/verify-manifest.mjs", $sharedArtifact, "--public-key", $sharedPubHex, "--require-signature", "--json"); tampered_args = @("integrations/javascript/verify-manifest.mjs", $sharedTampered, "--json"); exe = $nodeExe },
        @{ name = "java"; valid_args = @("-cp", $javaClasses, "NreaManifestVerifier", $sharedArtifact, "--public-key-hex", $sharedPubHex, "--require-signature", "--json"); tampered_args = @("-cp", $javaClasses, "NreaManifestVerifier", $sharedTampered, "--json"); exe = $javaExe },
        @{ name = "python"; valid_args = @("integrations/python-verifier/verify_manifest.py", $sharedArtifact, "--public-key-hex", $sharedPubHex, "--require-signature", "--json"); tampered_args = @("integrations/python-verifier/verify_manifest.py", $sharedTampered, "--json"); exe = $pythonExe }
    )
    foreach ($m in $matrix) {
        if ($m.name -eq "java" -and $javaExit -ne 0) {
            $entry = [PSCustomObject]@{ verifier = $m.name; status = "FAIL"; valid_exit = $null; valid_ok = $null; valid_trusted = $null; tampered_exit = $null; tampered_ok = $null }
            $crossCheck += $entry
            $crossLines.Add("$($m.name): FAIL (verifier did not compile)")
            continue
        }
        $v = Invoke-Tool -Exe $m.exe -ArgList $m.valid_args -LogPrefix (Join-Path $logDir "cross-$($m.name)-valid")
        $t = Invoke-Tool -Exe $m.exe -ArgList $m.tampered_args -LogPrefix (Join-Path $logDir "cross-$($m.name)-tampered")
        $vOk = $null; $vTrusted = $null; $tOk = $null
        try { $vj = $v.StdOut | ConvertFrom-Json; $vOk = [bool]$vj.ok; $vTrusted = $vj.signature_trusted } catch { }
        try { $tj = $t.StdOut | ConvertFrom-Json; $tOk = [bool]$tj.ok } catch { }
        $okEntry = ($v.ExitCode -eq 0 -and $vOk -eq $true -and $vTrusted -eq $true -and $t.ExitCode -eq 1 -and $tOk -eq $false)
        $entry = [PSCustomObject]@{
            verifier = $m.name
            status = if ($okEntry) { "PASS" } else { "FAIL" }
            valid_exit = $v.ExitCode
            valid_ok = $vOk
            valid_trusted = $vTrusted
            tampered_exit = $t.ExitCode
            tampered_ok = $tOk
        }
        $crossCheck += $entry
        $crossLines.Add("$($m.name): $($entry.status) valid_exit=$($v.ExitCode) valid_ok=$vOk valid_trusted=$vTrusted tampered_exit=$($t.ExitCode) tampered_ok=$tOk")
    }
    $crossText = ($crossLines -join "`n") + "`n"
    Write-EvidenceFile -Name "cross-check.log" -Text $crossText | Out-Null
    $crossPass = @($crossCheck | Where-Object { $_.status -ne "PASS" }).Count -eq 0

    # 9. Summary + evidence hygiene.
    $optionalDotnet = @("dotnet-existing", "dotnet-selftest")
    $requiredFail = @($suiteResults | Where-Object { ($optionalDotnet -notcontains $_.name) -and ($_.status -ne "PASS") }).Count -gt 0
    $dotnetFail = @($suiteResults | Where-Object { ($optionalDotnet -contains $_.name) -and ($_.status -eq "FAIL") }).Count -gt 0
    $overallOk = (-not $requiredFail) -and (-not $dotnetFail) -and $crossPass
    $generatedUtc = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
    $summary = [PSCustomObject]@{
        schema_version = "1.0"
        generated_utc = $generatedUtc
        overall = if ($overallOk) { "PASS" } else { "FAIL" }
        platform = $osVersion
        toolchains = [PSCustomObject]@{
            nrea = $verNrea
            java = $verJava
            javac = $verJavac
            python = $verPython
            cryptography = $verCryptography
            node = $verNode
            dotnet = $verDotnet
        }
        suites = $suiteResults
        cross_check = $crossCheck
        notes = @(
            "All fixtures and keys were throwaway and created in a temporary directory; temp directory removed.",
            "Evidence sanitized: paths replaced, hex keys/hashes redacted, no secret material included."
        )
    }
    $summaryJson = ($summary | ConvertTo-Json -Depth 8) + "`n"
    $summaryTxtLines = New-Object System.Collections.Generic.List[string]
    $summaryTxtLines.Add("NREA verifier SDK tests")
    $summaryTxtLines.Add("generated_utc: $generatedUtc")
    $summaryTxtLines.Add("overall: $($summary.overall)")
    $summaryTxtLines.Add("platform: $osVersion")
    $summaryTxtLines.Add("toolchains: nrea=$verNrea; java=$verJava; javac=$verJavac; python=$verPython; cryptography=$verCryptography; node=$verNode; dotnet=$verDotnet")
    foreach ($s in $suiteResults) {
        $summaryTxtLines.Add("suite $($s.name): $($s.status) (exit=$($s.exit_code), passed=$($s.passed), failed=$($s.failed), $($s.duration_seconds)s, log=$($s.log_file))")
    }
    foreach ($c in $crossCheck) {
        $summaryTxtLines.Add("cross-check $($c.verifier): $($c.status) (valid exit=$($c.valid_exit), tampered exit=$($c.tampered_exit))")
    }
    $summaryTxt = ($summaryTxtLines -join "`n") + "`n"
    $sanitizedSummaryJson = Write-EvidenceFile -Name "summary.json" -Text $summaryJson
    $sanitizedSummaryTxt = Write-EvidenceFile -Name "summary.txt" -Text $summaryTxt
    Write-Host "EVIDENCE: benchmarks/raw/sdk-verifiers/summary.txt"
    Write-Host $sanitizedSummaryTxt.TrimEnd()
    if (-not $overallOk) {
        Write-Host "RESULT: FAIL"
        exit 1
    }
    Write-Host "RESULT: PASS"
    exit 0
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)"
    exit 1
}
finally {
    if (Test-Path $tmp) {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }
}
