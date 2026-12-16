# Run the first-party native-audit-demo self-tests.
# PE executables run natively on Windows. ELF executables run through WSL
# when available; otherwise the ELF self-test is reported as skipped.
$ErrorActionPreference = 'Stop'

$release = Join-Path $PSScriptRoot 'release'
$checks = 0
$passed = 0
$failed = 0

function Check-Pe {
    param([string]$Path, [string]$Mode)
    $script:checks++
    $item = Get-Item $Path
    if ($Mode -eq 'self-test') {
        $out = & $item.FullName '--self-test' 2>&1 | ForEach-Object { "$_" }
    } else {
        $out = & $item.FullName 2>&1 | ForEach-Object { "$_" }
    }
    $code = $LASTEXITCODE
    $text = ($out -join "`n").Trim()
    if ($Mode -eq 'self-test') {
        $ok = ($code -eq 0) -and ($text -match 'PASS 5/5 checks')
    } else {
        $ok = ($code -eq 0) -and ($text -match 'native-audit-demo total=')
    }
    if ($ok) {
        $script:passed++
        Write-Host "ok $($item.Name) ($Mode): $text"
    } else {
        $script:failed++
        Write-Host "FAIL $($item.Name) ($Mode) exit=$code output=$text"
    }
}

$peVariants = @(
    'baseline\win\native-audit-debug.exe',
    'stripped\win\native-audit-stripped.exe'
)
foreach ($rel in $peVariants) {
    $full = Join-Path $release $rel
    if (-not (Test-Path $full)) { throw "missing PE fixture: $rel" }
    Check-Pe -Path $full -Mode 'self-test'
    Check-Pe -Path $full -Mode 'default'
}

# Synthetic PE is a parser fixture only; verify its magic and that it is present.
$checks++
$synthetic = Join-Path $release 'synthetic\native-audit-synthetic.exe'
if (Test-Path $synthetic) {
    $bytes = [System.IO.File]::ReadAllBytes($synthetic)
    if ($bytes.Length -gt 2 -and $bytes[0] -eq 0x4d -and $bytes[1] -eq 0x5a) {
        $passed++
        Write-Host "ok native-audit-synthetic.exe (synthetic parser fixture, MZ magic, $($bytes.Length) bytes)"
    } else {
        $failed++
        Write-Host 'FAIL native-audit-synthetic.exe magic'
    }
} else {
    $failed++
    Write-Host 'FAIL native-audit-synthetic.exe missing'
}

$wslOk = $false
if (Get-Command wsl.exe -ErrorAction SilentlyContinue) {
    & wsl -e true 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { $wslOk = $true }
}
if ($wslOk) {
    $winRelease = (Resolve-Path $release).Path
    $wslRelease = (& wsl -e wslpath -u $winRelease).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $wslRelease) { throw 'wslpath failed for release directory' }
    $elfVariants = @(
        'baseline/linux/native-audit-debug.elf',
        'baseline/linux/native-audit-symbols.elf',
        'baseline/linux/native-audit-debuglink.elf',
        'stripped/linux/native-audit-stripped.elf'
    )
    foreach ($rel in $elfVariants) {
        $checks++
        $out = & wsl -e bash -lc "cd '$wslRelease' && ./$rel --self-test" 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
        $text = ($out -join "`n").Trim()
        if ($code -eq 0 -and $text -match 'PASS 5/5 checks') {
            $passed++
            Write-Host "ok $(Split-Path -Leaf $rel) (self-test): $text"
        } else {
            $failed++
            Write-Host "FAIL $(Split-Path -Leaf $rel) exit=$code output=$text"
        }
    }
    Write-Host "native-audit-demo self-test: $passed/$checks checks passed"
} else {
    Write-Host 'SKIP ELF self-test: WSL unavailable (PE and synthetic checks still ran)'
    Write-Host "native-audit-demo self-test: $passed/$checks PE/synthetic checks passed"
}
if ($failed -gt 0) { exit 1 }
if ($passed -ne $checks) { exit 1 }
exit 0
