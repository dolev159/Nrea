# Runs the full NREA pipeline on every first-party fixture and records raw evidence.
# Usage (from repo root):  powershell -ExecutionPolicy Bypass -File scripts/run-benchmarks.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

Write-Host "== build nrea (release) =="
cargo build --release -p nrea-cli
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
$nrea = (Resolve-Path "target\release\nrea.exe").Path

$dotnetRelease = Join-Path $root "fixtures\dotnet-demo\artifacts\release"
if (Get-Command dotnet -ErrorAction SilentlyContinue) {
    Write-Host "== build dotnet-demo fixture =="
    & powershell -ExecutionPolicy Bypass -File "fixtures\dotnet-demo\build.ps1"
    if ($LASTEXITCODE -ne 0) { throw "dotnet demo build failed" }
} elseif (-not (Test-Path $dotnetRelease)) {
    throw "dotnet SDK not found and fixtures/dotnet-demo/artifacts/release is missing"
}

New-Item -ItemType Directory -Force -Path "benchmarks\raw","benchmarks\results" | Out-Null

function Invoke-Nrea {
    param([string[]]$NreaArgs, [switch]$AllowGate)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $nrea @NreaArgs 2>&1 | ForEach-Object { Write-Host "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($code -ne 0 -and -not ($AllowGate -and $code -eq 1)) {
        throw "nrea $($NreaArgs -join ' ') failed with exit code $code"
    }
    return $code
}

function Run-Fixture {
    param(
        [string]$Name,
        [string]$ReleaseDir,
        [string]$TaskFile,
        [string]$Command
    )
    Write-Host "== fixture: $Name =="
    $raw = Join-Path $root "benchmarks\raw\$Name"
    New-Item -ItemType Directory -Force -Path $raw | Out-Null
    $work = Join-Path $env:TEMP ("nrea-bench-" + $Name + "-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    $out = Join-Path $work "protected"
    try {
        $null = Invoke-Nrea -AllowGate -NreaArgs @("scan", $ReleaseDir, "--json", "$raw\scan-baseline.json", "--sarif", "$raw\scan-baseline.sarif")
        $null = Invoke-Nrea -NreaArgs @("protect", $ReleaseDir, "--output", $out, "--dry-run", "--json", "$raw\protect-dryrun.json")
        if (Test-Path $out) { throw "dry-run created output directory" }
        $null = Invoke-Nrea -AllowGate -NreaArgs @("protect", $ReleaseDir, "--output", $out, "--json", "$raw\protect.json")
        $null = Invoke-Nrea -NreaArgs @("verify", $out, "--json", "$raw\verify.json")

        # Provenance attestation + verification with a throwaway key kept only in temp.
        $provKey = Join-Path $work "provenance-key.json"
        $provPub = Join-Path $work "provenance-pub.json"
        $null = Invoke-Nrea -NreaArgs @("keygen", "--out", $provKey, "--public-out", $provPub)
        $null = Invoke-Nrea -NreaArgs @("attest", $out, "--sign-key", $provKey, "--json", "$raw\provenance.json")
        Copy-Item (Join-Path $out "nrea-provenance.json") "$raw\provenance-file.json" -Force
        $null = Invoke-Nrea -NreaArgs @("verify", $out, "--provenance", "--public-key", $provPub, "--provenance-json", "$raw\verify-provenance.json", "--json", "$raw\verify.json")
        $null = Invoke-Nrea -NreaArgs @("compare", $ReleaseDir, $out, "--json", "$raw\compare.json")
        $null = Invoke-Nrea -AllowGate -NreaArgs @("scan", $out, "--json", "$raw\scan-protected.json")

        # Controlled tampering: modify one runtime file in a copy, verify must fail.
        $tamper = Join-Path $work "tamper"
        Copy-Item -Recurse $out $tamper
        $manifest = Get-Content "$raw\verify.json" -Raw | ConvertFrom-Json
        $tamperFile = "app.js"
        if ($Name -eq "generic-release") { $tamperFile = "bin/demo-app.txt" }
        if ($Name -eq "dotnet-demo") { $tamperFile = "Nrea.Demo.runtimeconfig.json" }
        Add-Content -Path (Join-Path $tamper ($tamperFile -replace "/", "\")) -Value " "
        $tamperCode = Invoke-Nrea -AllowGate -NreaArgs @("verify", $tamper, "--json", "$raw\verify-tampered.json")
        if ($tamperCode -ne 1) { throw "tamper test did not fail verification" }

        if ($Command) {
            $baseCmd = $Command.Replace("{DIR}", $ReleaseDir)
            $protCmd = $Command.Replace("{DIR}", $out)
            $null = Invoke-Nrea -AllowGate -NreaArgs @("benchmark", $ReleaseDir, "--command", $baseCmd, "--runs", "5", "--json", "$raw\benchmark-baseline.json")
            $null = Invoke-Nrea -NreaArgs @("benchmark", $out, "--command", $protCmd, "--runs", "5", "--json", "$raw\benchmark-protected.json")
        } else {
            $null = Invoke-Nrea -NreaArgs @("benchmark", $out, "--runs", "1", "--json", "$raw\benchmark-protected.json")
        }
        $null = Invoke-Nrea -NreaArgs @("ai", "benchmark", $ReleaseDir, "--protected", $out, "--tasks", $TaskFile, "--json", "$raw\ai-benchmark.json")
        $null = Invoke-Nrea -AllowGate -NreaArgs @("ai", "scan", $ReleaseDir, "--tasks", $TaskFile, "--json", "$raw\ai-scan-baseline.json")
        $null = Invoke-Nrea -AllowGate -NreaArgs @("ai", "scan", $out, "--tasks", $TaskFile, "--json", "$raw\ai-scan-protected.json")
        $null = Invoke-Nrea -NreaArgs @("sbom", $out, "--output", "$raw\sbom.json")
        $null = Invoke-Nrea -NreaArgs @(
            "report", "--input", "$raw\scan-protected.json", "--format", "html",
            "--output", "benchmarks\results\$Name-dashboard.html",
            "--protect", "$raw\protect.json", "--compare", "$raw\compare.json",
            "--verify", "$raw\verify.json", "--benchmark", "$raw\benchmark-protected.json",
            "--ai", "$raw\ai-benchmark.json", "--llm-dir", "$raw"
        )
    } finally {
        if (Test-Path $work) { Remove-Item -Recurse -Force $work }
    }
}

Run-Fixture -Name "generic-release" -ReleaseDir "fixtures\generic-release" -TaskFile "benchmarks\tasks\generic-release.json" -Command ""
Run-Fixture -Name "javascript-demo" -ReleaseDir "fixtures\javascript-demo" -TaskFile "benchmarks\tasks\javascript-demo.json" -Command "node `"{DIR}\app.js`""
Run-Fixture -Name "dotnet-demo" -ReleaseDir $dotnetRelease -TaskFile "benchmarks\tasks\dotnet-demo.json" -Command "`"{DIR}\Nrea.Demo.exe`" --self-test"

Write-Host "== done. Evidence in benchmarks\raw\<fixture>\ and dashboards in benchmarks\results\ =="
