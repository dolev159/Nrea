# Functional self-test for the synthetic NREA Java fixture.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File self-test.ps1
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$jarPath = Join-Path $root 'release\app.jar'
if (-not (Test-Path $jarPath)) {
    throw "release/app.jar not found; run build.ps1 first"
}

$output = & java -cp $jarPath demo.Main --self-test 2>&1
$code = $LASTEXITCODE
$output | ForEach-Object { Write-Output $_ }
if ($code -ne 0) {
    Write-Error "self-test exited with code $code"
    exit $code
}
if (-not (($output | Out-String) -match 'PASS')) {
    Write-Error 'self-test did not print PASS'
    exit 1
}
Write-Output "functional self-test exit code: $code"
exit 0
