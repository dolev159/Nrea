# Builds Nrea.Demo in Release, publishes it to artifacts/release, and runs --self-test.
# Usage: pwsh -File build.ps1   (or: powershell -ExecutionPolicy Bypass -File build.ps1)
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $root
try {
    dotnet publish -c Release -o artifacts/release --nologo
    if ($LASTEXITCODE -ne 0) {
        Write-Host "publish failed with exit code $LASTEXITCODE"
        exit $LASTEXITCODE
    }

    $exe = Join-Path $root 'artifacts/release/Nrea.Demo.exe'
    & $exe --self-test
    $code = $LASTEXITCODE
    Write-Host "self-test exit code: $code"
    exit $code
}
finally {
    Pop-Location
}
