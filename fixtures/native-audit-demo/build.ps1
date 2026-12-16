# Build the first-party native-audit-demo fixtures.
# Windows PE: MSVC cl.exe (Visual Studio Build Tools) in a temp directory.
# Linux ELF: gcc/binutils via WSL (Ubuntu) in a temp directory.
# Also emits a deterministic synthetic PE with debug sections, a COFF symbol
# table, and a placeholder absolute PDB path for parser/redaction coverage.
# All outputs are synthetic and contain no personal paths.
param(
    [string]$ReleaseDir = (Join-Path $PSScriptRoot 'release'),
    [string]$ReportPath = ''
)
$ErrorActionPreference = 'Stop'

$src = Join-Path $PSScriptRoot 'src\native_audit_demo.c'
if (-not (Test-Path $src)) { throw "fixture source missing: $src" }

function Set-U16 {
    param([byte[]]$Buf, [int]$Off, [uint16]$Value)
    $b = [BitConverter]::GetBytes($Value)
    [Array]::Copy($b, 0, $Buf, $Off, 2)
}
function Set-U32 {
    param([byte[]]$Buf, [int]$Off, [uint32]$Value)
    $b = [BitConverter]::GetBytes($Value)
    [Array]::Copy($b, 0, $Buf, $Off, 4)
}
function Set-Name8 {
    param([byte[]]$Buf, [int]$Off, [string]$Name)
    $nb = [System.Text.Encoding]::ASCII.GetBytes($Name)
    [Array]::Copy($nb, 0, $Buf, $Off, [Math]::Min(8, $nb.Length))
}
function Set-Section {
    param([byte[]]$Buf, [int]$Off, [string]$Name, [uint32]$VirtualSize, [uint32]$VirtualAddress,
          [uint32]$RawSize, [uint32]$RawPtr, [uint32]$Characteristics)
    Set-Name8 $Buf $Off $Name
    Set-U32 $Buf ($Off + 8) $VirtualSize
    Set-U32 $Buf ($Off + 12) $VirtualAddress
    Set-U32 $Buf ($Off + 16) $RawSize
    Set-U32 $Buf ($Off + 20) $RawPtr
    Set-U32 $Buf ($Off + 36) $Characteristics
}

function New-SyntheticPe {
    param([string]$OutPath)
    $bytes = New-Object byte[] 0x928
    $bytes[0] = [byte][char]'M'
    $bytes[1] = [byte][char]'Z'
    Set-U32 $bytes 0x3c 0x40
    $pe = [System.Text.Encoding]::ASCII.GetBytes("PE`0`0")
    [Array]::Copy($pe, 0, $bytes, 0x40, 4)
    # COFF header at 0x44.
    Set-U16 $bytes 0x44 0x8664
    Set-U16 $bytes 0x46 3
    Set-U32 $bytes 0x4c 0x900
    Set-U32 $bytes 0x50 2
    Set-U16 $bytes 0x54 240
    Set-U16 $bytes 0x56 0x22
    # PE32+ optional header at 0x58.
    Set-U16 $bytes 0x58 0x20b
    Set-U32 $bytes (0x58 + 32) 0x1000
    Set-U32 $bytes (0x58 + 36) 0x200
    Set-U32 $bytes (0x58 + 56) 0x4000
    Set-U32 $bytes (0x58 + 60) 0x200
    Set-U16 $bytes (0x58 + 68) 3
    Set-U32 $bytes (0x58 + 108) 16
    # Data directory 6 (debug) at 0x58 + 112 + 6*8.
    Set-U32 $bytes (0x58 + 112 + 48) 0x3000
    Set-U32 $bytes (0x58 + 112 + 52) 28
    # Section table at 0x148.
    Set-Section $bytes 0x148 '.text' 0x200 0x1000 0x200 0x200 0x60000020
    Set-Section $bytes 0x170 '.debug' 0x100 0x2000 0x100 0x400 0x40000040
    Set-Section $bytes 0x198 '.rdata' 0x400 0x3000 0x400 0x500 0x40000040
    # Debug directory entry at file offset 0x500 (RVA 0x3000), CodeView type 2.
    $pdbPath = 'C:\build\agent\synthetic-app.pdb'
    $pdbBytes = [System.Text.Encoding]::ASCII.GetBytes($pdbPath)
    $recLen = 24 + $pdbBytes.Length + 1
    Set-U32 $bytes 0x50c 2
    Set-U32 $bytes 0x510 $recLen
    Set-U32 $bytes 0x514 0x3100
    Set-U32 $bytes 0x518 0x600
    # CodeView RSDS record at file offset 0x600 (RVA 0x3100).
    $rsds = [System.Text.Encoding]::ASCII.GetBytes('RSDS')
    [Array]::Copy($rsds, 0, $bytes, 0x600, 4)
    for ($i = 0; $i -lt 16; $i++) { $bytes[0x604 + $i] = [byte]$i }
    Set-U32 $bytes 0x614 1
    [Array]::Copy($pdbBytes, 0, $bytes, 0x618, $pdbBytes.Length)
    $bytes[0x618 + $pdbBytes.Length] = 0
    # COFF symbol table at 0x900 (2 zeroed 18-byte entries) + 4-byte string table size.
    Set-U32 $bytes 0x924 4
    [System.IO.File]::WriteAllBytes($OutPath, $bytes)
}

function Assert-CleanBinary {
    param([string]$Path, [string[]]$ExtraForbidden)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $text = [System.Text.Encoding]::GetEncoding(28591).GetString($bytes)
    if ($text -match '[A-Za-z]:\\+Users\\+') { throw "personal user path leaked in $Path" }
    $needles = @($env:USERPROFILE, $PSScriptRoot, $env:TEMP)
    if ($ExtraForbidden) { $needles += $ExtraForbidden }
    foreach ($n in $needles) {
        if ($n -and $text.IndexOf($n, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            throw "local path leaked in $Path"
        }
    }
}

$baselineWin = Join-Path $ReleaseDir 'baseline\win'
$strippedWin = Join-Path $ReleaseDir 'stripped\win'
$baselineLinux = Join-Path $ReleaseDir 'baseline\linux'
$strippedLinux = Join-Path $ReleaseDir 'stripped\linux'
$syntheticDir = Join-Path $ReleaseDir 'synthetic'
foreach ($d in @($baselineWin, $strippedWin, $baselineLinux, $strippedLinux, $syntheticDir)) {
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    Get-ChildItem -Path $d -File -ErrorAction SilentlyContinue | Remove-Item -Force
}

$winWork = Join-Path $env:TEMP ('nrea-native-audit-win-' + [guid]::NewGuid().ToString('N'))
$elfWork = Join-Path $env:TEMP ('nrea-native-audit-elf-' + [guid]::NewGuid().ToString('N'))
$clVersion = ''
$gccVersion = ''
$ldVersion = ''
$stripVersion = ''
$objcopyVersion = ''
$uname = ''

try {
    # ---- Windows PE via MSVC cl.exe ----
    $vcvars = $null
    $clOnPath = Get-Command cl.exe -ErrorAction SilentlyContinue
    if (-not $clOnPath) {
        $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
        if (Test-Path $vswhere) {
            $inst = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
            if ($inst) {
                $cand = Join-Path $inst.Trim() 'VC\Auxiliary\Build\vcvars64.bat'
                if (Test-Path $cand) { $vcvars = $cand }
            }
        }
    }
    if (-not $vcvars -and -not $clOnPath) {
        throw 'MSVC cl.exe not found on PATH and Visual Studio Build Tools vcvars64.bat not found; install the MSVC x64 build tools to rebuild PE fixtures.'
    }
    New-Item -ItemType Directory -Force -Path (Join-Path $winWork 'src') | Out-Null
    Copy-Item $src (Join-Path $winWork 'src\native_audit_demo.c')
    $debugExe = Join-Path $baselineWin 'native-audit-debug.exe'
    $stripExe = Join-Path $strippedWin 'native-audit-stripped.exe'
    $vcLine = if ($vcvars) { "call `"$vcvars`" >nul" } else { '' }
    $bat = @"
@echo off
$vcLine
cd /d "$winWork"
cl /nologo /W3 /O2 /MT /Brepro /Zi /Fe:native-audit-debug.exe /Fd:native-audit-debug.pdb src\native_audit_demo.c /link /DEBUG /PDBALTPATH:native-audit-debug.pdb /Brepro /INCREMENTAL:NO
if errorlevel 1 exit /b 1
cl /nologo /W3 /O2 /MT /Brepro /Fe:native-audit-stripped.exe src\native_audit_demo.c /link /Brepro /INCREMENTAL:NO
if errorlevel 1 exit /b 1
exit /b 0
"@
    $batPath = Join-Path $winWork 'build.bat'
    Set-Content -Path $batPath -Value $bat -Encoding ascii
    $buildOut = & cmd /c $batPath 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { throw "MSVC fixture build failed:`n$($buildOut -join "`n")" }
    Copy-Item (Join-Path $winWork 'native-audit-debug.exe') $debugExe -Force
    Copy-Item (Join-Path $winWork 'native-audit-stripped.exe') $stripExe -Force
    $verBat = Join-Path $winWork 'version.bat'
    $verText = if ($vcvars) { "call `"$vcvars`" >nul`r`ncl 2>&1`r`nexit /b 0" } else { "cl 2>&1`r`nexit /b 0" }
    Set-Content -Path $verBat -Value $verText -Encoding ascii
    $verOut = & cmd /c $verBat 2>&1 | ForEach-Object { "$_" }
    $clVersion = (@($verOut | Where-Object { $_ -match 'Compiler Version' }) + @(''))[0].Trim()
    if (-not (Test-Path $debugExe) -or -not (Test-Path $stripExe)) { throw 'MSVC outputs missing' }

    # ---- Linux ELF via WSL gcc/binutils ----
    $wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
    if (-not $wsl) { throw 'wsl.exe not found; WSL with gcc/binutils is required to rebuild ELF fixtures.' }
    $gccProbe = & wsl -e bash -lc 'command -v gcc' 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0 -or -not ($gccProbe -match 'gcc')) {
        throw "WSL gcc not available: $($gccProbe -join ' ')"
    }
    New-Item -ItemType Directory -Force -Path (Join-Path $elfWork 'src'), (Join-Path $elfWork 'out') | Out-Null
    Copy-Item $src (Join-Path $elfWork 'src\native_audit_demo.c')
    $wslWork = (& wsl -e wslpath -u $elfWork).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $wslWork) { throw 'wslpath failed for ELF build directory' }
    $q = $wslWork.Replace("'", "'\''")
    $elfScript = @'
set -euo pipefail
cd '__WORK__'
COMMON=(-O2 "-fdebug-prefix-map=__WORK__=." "-ffile-prefix-map=__WORK__=." -Wl,--build-id=sha1)
gcc "${COMMON[@]}" -g -o out/native-audit-debug.elf src/native_audit_demo.c
gcc "${COMMON[@]}" -o out/native-audit-symbols.elf src/native_audit_demo.c
gcc "${COMMON[@]}" -s -o out/native-audit-stripped.elf src/native_audit_demo.c
gcc "${COMMON[@]}" -g -o out/native-audit-debuglink.elf src/native_audit_demo.c
objcopy --only-keep-debug out/native-audit-debuglink.elf out/native-audit-debuglink.debug
strip --strip-all out/native-audit-debuglink.elf
(cd out && objcopy --add-gnu-debuglink=native-audit-debuglink.debug native-audit-debuglink.elf)
rm -f out/native-audit-debuglink.debug
'@
    $elfScript = $elfScript.Replace('__WORK__', $q).Replace("`r`n", "`n")
    $elfScriptPath = Join-Path $elfWork 'build.sh'
    [System.IO.File]::WriteAllText($elfScriptPath, $elfScript, (New-Object System.Text.UTF8Encoding($false)))
    $elfOut = & wsl -e bash "$wslWork/build.sh" 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { throw "ELF fixture build failed:`n$($elfOut -join "`n")" }
    Copy-Item (Join-Path $elfWork 'out\native-audit-debug.elf') (Join-Path $baselineLinux 'native-audit-debug.elf') -Force
    Copy-Item (Join-Path $elfWork 'out\native-audit-symbols.elf') (Join-Path $baselineLinux 'native-audit-symbols.elf') -Force
    Copy-Item (Join-Path $elfWork 'out\native-audit-debuglink.elf') (Join-Path $baselineLinux 'native-audit-debuglink.elf') -Force
    Copy-Item (Join-Path $elfWork 'out\native-audit-stripped.elf') (Join-Path $strippedLinux 'native-audit-stripped.elf') -Force
    $gccVersion = ((& wsl -e bash -lc 'gcc --version | head -1') | Select-Object -First 1).Trim()
    $ldVersion = ((& wsl -e bash -lc 'ld --version | head -1') | Select-Object -First 1).Trim()
    $stripVersion = ((& wsl -e bash -lc 'strip --version | head -1') | Select-Object -First 1).Trim()
    $objcopyVersion = ((& wsl -e bash -lc 'objcopy --version | head -1') | Select-Object -First 1).Trim()
    $uname = ((& wsl -e bash -lc 'uname -srm') | Select-Object -First 1).Trim()

    # ---- Deterministic synthetic PE for debug sections/COFF/redaction ----
    $syntheticExe = Join-Path $syntheticDir 'native-audit-synthetic.exe'
    New-SyntheticPe -OutPath $syntheticExe

    # ---- Path hygiene checks on every committed binary ----
    Assert-CleanBinary $debugExe @($winWork)
    Assert-CleanBinary $stripExe @($winWork)
    Assert-CleanBinary (Join-Path $baselineLinux 'native-audit-debug.elf') @($elfWork, $wslWork)
    Assert-CleanBinary (Join-Path $baselineLinux 'native-audit-symbols.elf') @($elfWork, $wslWork)
    Assert-CleanBinary (Join-Path $baselineLinux 'native-audit-debuglink.elf') @($elfWork, $wslWork)
    Assert-CleanBinary (Join-Path $strippedLinux 'native-audit-stripped.elf') @($elfWork, $wslWork)
    Assert-CleanBinary $syntheticExe @($winWork, $elfWork)

    $outputs = @(
        'baseline/win/native-audit-debug.exe',
        'stripped/win/native-audit-stripped.exe',
        'baseline/linux/native-audit-debug.elf',
        'baseline/linux/native-audit-symbols.elf',
        'baseline/linux/native-audit-debuglink.elf',
        'stripped/linux/native-audit-stripped.elf',
        'synthetic/native-audit-synthetic.exe'
    )
    $files = @()
    foreach ($rel in $outputs) {
        $full = Join-Path $ReleaseDir ($rel.Replace('/', '\'))
        $item = Get-Item $full
        $files += [ordered]@{
            path = "fixtures/native-audit-demo/release/$rel"
            bytes = $item.Length
            sha256 = (Get-FileHash -Algorithm SHA256 -Path $full).Hash.ToLowerInvariant()
        }
    }
    $report = [ordered]@{
        schema_version = '1.0'
        label = 'MEASURED'
        generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        fixture = 'fixtures/native-audit-demo'
        toolchain = [ordered]@{
            msvc_cl = $clVersion
            gcc = $gccVersion
            ld = $ldVersion
            strip = $stripVersion
            objcopy = $objcopyVersion
            uname = $uname
            pe_debug_flags = @('/O2', '/MT', '/Brepro', '/Zi', '/link /DEBUG /PDBALTPATH:native-audit-debug.pdb /Brepro /INCREMENTAL:NO')
            pe_stripped_flags = @('/O2', '/MT', '/Brepro', '/link /Brepro /INCREMENTAL:NO (no /DEBUG, no /Zi)')
            elf_debug_flags = @('-O2', '-g', '-fdebug-prefix-map=<work>=.', '-ffile-prefix-map=<work>=.', '-Wl,--build-id=sha1')
            elf_stripped_flags = @('-O2', '-s', '-fdebug-prefix-map=<work>=.', '-ffile-prefix-map=<work>=.', '-Wl,--build-id=sha1')
            elf_debuglink_flags = @('-O2', '-g', 'objcopy --only-keep-debug', 'strip --strip-all', 'objcopy --add-gnu-debuglink=native-audit-debuglink.debug')
        }
        outputs = $files
        synthetic_pe = 'Deterministic hand-built PE32+ (3 sections, .debug section, COFF symbol table with 2 entries, CodeView RSDS record with a generic absolute build-directory placeholder path ending in synthetic-app.pdb) generated by build.ps1; parser fixture only, not executable.'
    }
    if ($ReportPath) {
        $rp = if ([System.IO.Path]::IsPathRooted($ReportPath)) { $ReportPath } else { Join-Path (Get-Location) $ReportPath }
        $rpDir = Split-Path -Parent $rp
        if ($rpDir) { New-Item -ItemType Directory -Force -Path $rpDir | Out-Null }
        [System.IO.File]::WriteAllText($rp, (($report | ConvertTo-Json -Depth 8) + "`n"), (New-Object System.Text.UTF8Encoding($false)))
    }
    Write-Host "PE toolchain: $clVersion"
    Write-Host "ELF toolchain: $gccVersion ($uname)"
    foreach ($f in $files) { Write-Host ("{0} {1} bytes sha256={2}" -f $f.path, $f.bytes, $f.sha256) }
    Write-Host 'native-audit-demo fixture build complete'
}
finally {
    if (Test-Path $winWork) { Remove-Item -Recurse -Force $winWork }
    if (Test-Path $elfWork) { Remove-Item -Recurse -Force $elfWork }
}
