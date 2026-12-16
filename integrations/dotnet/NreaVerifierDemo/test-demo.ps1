# Smoke test for NreaVerifierDemo using the real nrea CLI to build a signed artifact.
# Usage: powershell -ExecutionPolicy Bypass -File integrations/dotnet/NreaVerifierDemo/test-demo.ps1
$ErrorActionPreference = "Stop"

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Resolve-Path (Join-Path $here "..\..\..")
$exeName = if ($IsWindows -or $env:OS -eq "Windows_NT") { "nrea.exe" } else { "nrea" }
$nrea = if ($env:NREA_BIN) { $env:NREA_BIN } else { Join-Path $repoRoot "target\release\$exeName" }
if (-not (Test-Path $nrea)) {
    Write-Host "SKIP: nrea CLI not found at $nrea (build with: cargo build --release -p nrea-cli)"
    exit 0
}

$demoProject = Join-Path $here "NreaVerifierDemo.csproj"
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("nrea-dotnet-verify-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null

function Invoke-Demo {
    param([string[]]$DemoArgs)
    & dotnet run --project $demoProject -c Release -- @DemoArgs | Out-Host
    return $LASTEXITCODE
}

try {
    $src = Join-Path $tmp "src"
    New-Item -ItemType Directory -Path $src | Out-Null
    Set-Content -Path (Join-Path $src "app.txt") -Value "hello nrea" -NoNewline
    $key = Join-Path $tmp "key.json"
    $artifact = Join-Path $tmp "artifact"

    & $nrea keygen --out $key | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "keygen failed" }
    & $nrea protect $src --output $artifact --sign-key $key | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "protect failed" }

    $code = Invoke-Demo @($artifact, "--require-signature")
    if ($code -ne 0) { throw "expected valid artifact to pass, got exit $code" }
    Write-Host "PASS: valid artifact verified"

    Set-Content -Path (Join-Path $artifact "app.txt") -Value "tampered" -NoNewline
    $code = Invoke-Demo @($artifact)
    if ($code -ne 1) { throw "expected tampered artifact to fail with exit 1, got $code" }
    Write-Host "PASS: tampered artifact detected"

    Set-Content -Path (Join-Path $artifact "extra.dll") -Value "unexpected" -NoNewline
    $code = Invoke-Demo @($artifact, "--json")
    if ($code -ne 1) { throw "expected unexpected file to fail with exit 1, got $code" }
    Write-Host "PASS: unexpected file detected"
}
finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
