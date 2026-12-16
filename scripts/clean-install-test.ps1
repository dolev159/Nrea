# Standalone installation smoke test outside the repository with an empty PATH.
# Usage (from repo root): powershell -ExecutionPolicy Bypass -File scripts/clean-install-test.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

cargo build --release -p nrea-cli
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
$bin = (Resolve-Path "target\release\nrea.exe").Path

$work = Join-Path $env:TEMP ("nrea-clean-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $work | Out-Null
Copy-Item $bin (Join-Path $work "nrea.exe")
Copy-Item -Recurse (Join-Path $root "fixtures\generic-release") (Join-Path $work "release")

$oldPath = $env:PATH
try {
    $env:PATH = ""
    Push-Location $work
    try {
        & ".\nrea.exe" --version; if ($LASTEXITCODE -ne 0) { throw "version failed" }
        & ".\nrea.exe" doctor --json ".\doctor.json"; if ($LASTEXITCODE -ne 0) { throw "doctor failed" }
        & ".\nrea.exe" scan ".\release" --json ".\scan.json"; $scanCode = $LASTEXITCODE
        & ".\nrea.exe" protect ".\release" --output ".\protected" --json ".\protect.json"; $protectCode = $LASTEXITCODE
        & ".\nrea.exe" verify ".\protected" --json ".\verify.json"; if ($LASTEXITCODE -ne 0) { throw "verify failed" }
        & ".\nrea.exe" compare ".\release" ".\protected" --json ".\compare.json"; if ($LASTEXITCODE -ne 0) { throw "compare failed" }
        & ".\nrea.exe" ai benchmark ".\release" --protected ".\protected" --tasks (Join-Path $root "benchmarks\tasks\generic-release.json") --json ".\ai.json"; if ($LASTEXITCODE -ne 0) { throw "ai benchmark failed" }
        Write-Host "standalone clean-PATH test OK (scan exit=$scanCode, protect exit=$protectCode)"
        $verify = Get-Content ".\verify.json" -Raw | ConvertFrom-Json
        Write-Host "verify ok=$($verify.ok) files=$($verify.files_verified)"
    } finally {
        Pop-Location
    }
} finally {
    $env:PATH = $oldPath
}
Write-Host "workspace: $work"
