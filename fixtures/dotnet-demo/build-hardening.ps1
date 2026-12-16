# Publishes .NET deployment/build-hardening variants of Nrea.Demo without editing
# Nrea.Demo.csproj, runs --self-test on each, and records the result (including exact
# publish errors) in artifacts/hardening-build-report.json.
#
# Variants:
#   hardened-singlefile : framework-dependent single-file (DebugType=none, no PDB/docs)
#   hardened-trimmed    : self-contained single-file trimmed (TrimMode=partial)
#   hardened-aot        : Native AOT self-contained (StripSymbols=true); needs MSVC linker
#
# Also attempts Obfuscar via `nrea harden` on top of the single-file output to record
# whether that combination is compatible (expected: not compatible, single-file has no DLL).
#
# Usage (from fixtures/dotnet-demo):
#   powershell -ExecutionPolicy Bypass -File build-hardening.ps1 [-NreaExe <path>] [-ReportPath <path>]
# Outputs stay under artifacts/ (git-ignored).
param(
    [string]$NreaExe = '',
    [string]$ReportPath = ''
)

$ErrorActionPreference = 'Stop'

$fixtureRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent (Split-Path -Parent $fixtureRoot)
if (-not $ReportPath) {
    $ReportPath = Join-Path $fixtureRoot 'artifacts\hardening-build-report.json'
}
if (-not $NreaExe) {
    $candidate = Join-Path $repoRoot 'target\release\nrea.exe'
    if (Test-Path $candidate) { $NreaExe = $candidate }
}

function Invoke-Capture {
    param([string]$Exe, [string[]]$CmdArgs, [string]$WorkingDirectory = '')
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    Push-Location
    try {
        if ($WorkingDirectory) { Set-Location $WorkingDirectory }
        $lines = & $Exe @CmdArgs 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    }
    finally {
        Pop-Location
        $ErrorActionPreference = $prev
    }
    return @{ ExitCode = $code; Output = (($lines | Out-String).TrimEnd())
    }
}

function Measure-Directory {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return @{ Files = 0; Bytes = 0 } }
    $files = @(Get-ChildItem -Path $Path -Recurse -File)
    $bytes = 0
    foreach ($f in $files) { $bytes += $f.Length }
    return @{ Files = $files.Count; Bytes = $bytes }
}

function Get-ErrorExcerpt {
    param([string]$Text)
    if (-not $Text) { return '' }
    $lines = $Text -split "`r?`n"
    $err = @($lines | Where-Object { $_ -match 'error\s+[A-Z]+\d+|error:|exited with code|not found' })
    if ($err.Count -gt 0) {
        return (($err | Select-Object -First 6) -join "`n")
    }
    return (($lines | Select-Object -Last 8) -join "`n")
}

$variants = @(
    @{
        Name = 'hardened-singlefile'
        Description = 'Framework-dependent single-file publish; no PDB/XML docs (DebugType=none, DebugSymbols=false)'
        Args = @(
            'publish', '-c', 'Release', '-o', 'artifacts/hardened-singlefile', '--nologo',
            '-p:PublishSingleFile=true',
            '-p:DebugType=none',
            '-p:DebugSymbols=false',
            '-p:GenerateDocumentationFile=false'
        )
    },
    @{
        Name = 'hardened-trimmed'
        Description = 'Self-contained single-file publish with ILLink trimming (TrimMode=partial); no PDB/XML docs'
        Args = @(
            'publish', '-c', 'Release', '-o', 'artifacts/hardened-trimmed', '--nologo',
            '-r', 'win-x64',
            '-p:SelfContained=true',
            '-p:PublishSingleFile=true',
            '-p:PublishTrimmed=true',
            '-p:TrimMode=partial',
            '-p:DebugType=none',
            '-p:DebugSymbols=false',
            '-p:GenerateDocumentationFile=false'
        )
    },
    @{
        Name = 'hardened-aot'
        Description = 'Native AOT self-contained publish (PublishAot=true, StripSymbols=true); requires MSVC C++ linker'
        Args = @(
            'publish', '-c', 'Release', '-o', 'artifacts/hardened-aot', '--nologo',
            '-r', 'win-x64',
            '-p:SelfContained=true',
            '-p:PublishAot=true',
            '-p:StripSymbols=true',
            '-p:DebugType=none',
            '-p:DebugSymbols=false'
        )
    }
)

$report = @{
    schema_version = '1.0'
    fixture = 'fixtures/dotnet-demo'
    generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    variants = @()
    obfuscar_compat = @()
}

foreach ($v in $variants) {
    $outRel = "artifacts/$($v.Name)"
    $outAbs = Join-Path $fixtureRoot $outRel
    if (Test-Path $outAbs) { Remove-Item -Recurse -Force $outAbs }

    Write-Host "== publishing $($v.Name) =="
    $pub = Invoke-Capture -Exe 'dotnet' -CmdArgs $v.Args -WorkingDirectory $fixtureRoot
    $exePath = Join-Path $outAbs 'Nrea.Demo.exe'
    $exeExists = Test-Path $exePath
    $selfTestCode = $null
    $selfTestOutput = ''
    if ($pub.ExitCode -eq 0 -and $exeExists) {
        $st = Invoke-Capture -Exe $exePath -CmdArgs @('--self-test') -WorkingDirectory $fixtureRoot
        $selfTestCode = $st.ExitCode
        $selfTestOutput = $st.Output
    }
    $measure = Measure-Directory -Path $outAbs
    $valid = ($pub.ExitCode -eq 0) -and $exeExists -and ($selfTestCode -eq 0)
    $entry = @{
        name = $v.Name
        description = $v.Description
        output_dir = "fixtures/dotnet-demo/$outRel"
        publish_args = @('dotnet') + $v.Args
        publish_exit_code = $pub.ExitCode
        publish_error = $(if ($pub.ExitCode -ne 0) { Get-ErrorExcerpt -Text $pub.Output } else { '' })
        publish_log = $pub.Output
        exe_exists = $exeExists
        files = $measure.Files
        bytes = $measure.Bytes
        exe_bytes = $(if ($exeExists) { (Get-Item $exePath).Length } else { 0 })
        self_test_exit_code = $selfTestCode
        self_test_output = $selfTestOutput
        valid = $valid
    }
    $report.variants += $entry
    if ($valid) {
        Write-Host "   publish ok, self-test PASS, files=$($measure.Files), bytes=$($measure.Bytes)"
    }
    else {
        Write-Host "   FAILED (publish=$($pub.ExitCode), self_test=$selfTestCode): $($entry.publish_error)"
    }
}

# Optional compatibility probe: Obfuscar on top of the single-file output.
$singleDirRel = 'fixtures/dotnet-demo/artifacts/hardened-singlefile'
$obfOutRel = 'fixtures/dotnet-demo/artifacts/hardened-singlefile-obfuscated'
$obfOutAbs = Join-Path $repoRoot $obfOutRel
$toolDir = 'tools/.tools/obfuscar'
$singleEntry = @($report.variants | Where-Object { $_.name -eq 'hardened-singlefile' })[0]
if ($singleEntry -and $singleEntry.valid -and $NreaExe -and (Test-Path $NreaExe) -and (Test-Path (Join-Path $repoRoot "$toolDir/obfuscar.console.exe"))) {
    foreach ($target in @('Nrea.Demo.dll', 'Nrea.Demo.exe')) {
        if (Test-Path $obfOutAbs) { Remove-Item -Recurse -Force $obfOutAbs }
        $jsonRel = "fixtures/dotnet-demo/artifacts/harden-compat-singlefile-$($target -replace '\.', '-').json"
        $jsonAbs = Join-Path $repoRoot $jsonRel
        if (Test-Path $jsonAbs) { Remove-Item -Force $jsonAbs }
        Write-Host "== probing obfuscar on single-file output (target $target) =="
        $h = Invoke-Capture -Exe $NreaExe -CmdArgs @(
            'harden', $singleDirRel, '--output', $obfOutRel,
            '--adapter', 'dotnet-obfuscar', '--target', $target,
            '--tool-dir', $toolDir, '--json', $jsonRel
        ) -WorkingDirectory $repoRoot
        $report.obfuscar_compat += @{
            source_dir = $singleDirRel
            target = $target
            command = @('nrea', 'harden', $singleDirRel, '--output', $obfOutRel, '--adapter', 'dotnet-obfuscar', '--target', $target, '--tool-dir', $toolDir, '--json', $jsonRel)
            exit_code = $h.ExitCode
            output = $h.Output
            compatible = ($h.ExitCode -eq 0)
        }
        Write-Host "   exit=$($h.ExitCode) $($h.Output)"
    }
}
elseif ($singleEntry -and $singleEntry.valid) {
    $report.obfuscar_compat += @{
        source_dir = $singleDirRel
        target = ''
        command = @()
        exit_code = $null
        output = 'Skipped: nrea.exe or tools/.tools/obfuscar/obfuscar.console.exe not found'
        compatible = $null
    }
}

$reportDir = Split-Path -Parent $ReportPath
if (-not (Test-Path $reportDir)) { New-Item -ItemType Directory -Force -Path $reportDir | Out-Null }
$json = $report | ConvertTo-Json -Depth 12
[System.IO.File]::WriteAllText($ReportPath, $json + "`n", (New-Object System.Text.UTF8Encoding($false)))
Write-Host "report written: $ReportPath"
exit 0
