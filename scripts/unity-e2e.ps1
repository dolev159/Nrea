# End-to-end NREA pipeline on the first-party synthetic Unity fixture.
# Builds the Unity player in batchmode, lets the NREA build hook write metadata
# (and run its post-build scan), then runs scan / protect / verify / benchmark
# and writes raw JSON evidence under benchmarks/raw/unity-demo/.
#
# Usage (from repo root):
#   powershell -ExecutionPolicy Bypass -File scripts/unity-e2e.ps1
# Optional:
#   $env:NREA_UNITY_PATH = full path to Unity.exe (default: 6000.7.0f1, then 6000.6.11f1)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Find-Unity {
    if ($env:NREA_UNITY_PATH -and (Test-Path $env:NREA_UNITY_PATH)) {
        return (Resolve-Path $env:NREA_UNITY_PATH).Path
    }
    $candidates = @(
        "C:\Program Files\Unity\Hub\Editor\6000.7.0f1\Editor\Unity.exe",
        "C:\Program Files\Unity\Hub\Editor\6000.6.11f1\Editor\Unity.exe"
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    throw "Unity Editor not found. Set NREA_UNITY_PATH to Unity.exe."
}

$unity = Find-Unity
Write-Host "== Unity Editor: $unity =="

$nrea = Join-Path $root "target\release\nrea.exe"
if (-not (Test-Path $nrea)) {
    Write-Host "== build nrea (release) =="
    cargo build --release -p nrea-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
}
$nrea = (Resolve-Path $nrea).Path

$project = Join-Path $root "fixtures\unity-demo"
$policy = Join-Path $project "nrea.policy.json"
$release = Join-Path $project "Builds\Windows64"
$exe = Join-Path $release "NreaUnityDemo.exe"
if (Test-Path $release) {
    Remove-Item -Recurse -Force $release
}

New-Item -ItemType Directory -Force -Path "benchmarks\raw\unity-demo", "benchmarks\results" | Out-Null
$raw = Join-Path $root "benchmarks\raw\unity-demo"
$logDir = Join-Path $env:TEMP ("nrea-unity-e2e-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$unityLog = Join-Path $logDir "unity-build.log"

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

Write-Host "== build Unity fixture (batchmode, Windows Standalone 64) =="
$env:NREA_BIN = $nrea
$env:NREA_UNITY_OUTPUT = $exe
$env:NREA_UNITY_SCAN_ON_BUILD = "1"
& $unity -batchmode -nographics -quit -projectPath $project `
    -executeMethod Nrea.DemoEditor.NreaDemoBuild.BuildWindows64 `
    -logFile $unityLog | Out-Null
$unityExit = $LASTEXITCODE
Write-Host "Unity exit code: $unityExit (log: $unityLog)"
if ($unityExit -ne 0) {
    if (Test-Path $unityLog) {
        Get-Content $unityLog | Select-String -Pattern "error CS|error:|Exception|An error occurred|Build failed|license|License" |
            Select-Object -First 40 | ForEach-Object { Write-Host $_.Line }
    }
    throw "Unity batchmode build failed with exit code $unityExit"
}
if (-not (Test-Path $exe)) { throw "Unity build did not produce $exe" }
if (-not (Test-Path (Join-Path $release "nrea-build-metadata.json"))) {
    throw "NreaBuildHook did not write nrea-build-metadata.json"
}
Copy-Item (Join-Path $release "nrea-build-metadata.json") (Join-Path $raw "unity-build-metadata.json") -Force
if (Test-Path (Join-Path $release "nrea-report.json")) {
    Copy-Item (Join-Path $release "nrea-report.json") (Join-Path $raw "unity-hook-scan-report.json") -Force
} else {
    Write-Host "WARNING: hook scan report nrea-report.json was not found in build folder"
}

Write-Host "== Unity player smoke test (baseline) =="
$smoke = Start-Process -FilePath $exe -ArgumentList @("-batchmode", "-nographics", "--self-test", "-logFile", (Join-Path $logDir "player-smoke.log")) -PassThru -Wait
Write-Host "Player self-test exit code: $($smoke.ExitCode)"
if ($smoke.ExitCode -ne 0) { throw "Unity player self-test failed" }

$work = Join-Path $env:TEMP ("nrea-unity-protect-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $work | Out-Null
$out = Join-Path $work "protected"
try {
    Write-Host "== nrea scan (baseline) =="
    $null = Invoke-Nrea -AllowGate -NreaArgs @("scan", $release, "--policy", $policy, "--json", "$raw\scan-baseline.json")
    Write-Host "== nrea protect --dry-run =="
    $null = Invoke-Nrea -NreaArgs @("protect", $release, "--output", $out, "--dry-run", "--policy", $policy, "--json", "$raw\protect-dryrun.json")
    if (Test-Path $out) { throw "dry-run created output directory" }
    Write-Host "== nrea protect (standard) =="
    $null = Invoke-Nrea -AllowGate -NreaArgs @("protect", $release, "--output", $out, "--policy", $policy, "--json", "$raw\protect.json")
    Write-Host "== nrea verify (protected) =="
    $null = Invoke-Nrea -NreaArgs @("verify", $out, "--json", "$raw\verify.json")
    Write-Host "== nrea compare =="
    $null = Invoke-Nrea -NreaArgs @("compare", $release, $out, "--policy", $policy, "--json", "$raw\compare.json")
    Write-Host "== nrea scan (protected) =="
    $null = Invoke-Nrea -AllowGate -NreaArgs @("scan", $out, "--policy", $policy, "--json", "$raw\scan-protected.json")

    Write-Host "== controlled tampering must fail verification =="
    $tamper = Join-Path $work "tamper"
    Copy-Item -Recurse $out $tamper
    Add-Content -Path (Join-Path $tamper "NreaUnityDemo_Data\Managed\Assembly-CSharp.dll") -Value " "
    $tamperCode = Invoke-Nrea -AllowGate -NreaArgs @("verify", $tamper, "--json", "$raw\verify-tampered.json")
    if ($tamperCode -ne 1) { throw "tamper test did not fail verification (exit code $tamperCode)" }

    Write-Host "== nrea benchmark (baseline vs protected) =="
    $baseCmd = "`"$exe`" -batchmode -nographics --self-test"
    $protExe = Join-Path $out "NreaUnityDemo.exe"
    $protCmd = "`"$protExe`" -batchmode -nographics --self-test"
    $null = Invoke-Nrea -AllowGate -NreaArgs @("benchmark", $release, "--command", $baseCmd, "--runs", "5", "--json", "$raw\benchmark-baseline.json")
    $null = Invoke-Nrea -AllowGate -NreaArgs @("benchmark", $out, "--command", $protCmd, "--runs", "5", "--json", "$raw\benchmark-protected.json")

    Write-Host "== nrea report (HTML dashboard) =="
    $null = Invoke-Nrea -NreaArgs @(
        "report", "--input", "$raw\scan-protected.json", "--format", "html",
        "--output", "benchmarks\results\unity-demo-dashboard.html",
        "--protect", "$raw\protect.json", "--compare", "$raw\compare.json",
        "--verify", "$raw\verify.json", "--benchmark", "$raw\benchmark-protected.json"
    )
} finally {
    if (Test-Path $work) { Remove-Item -Recurse -Force $work }
}

Write-Host "== done. Unity build verified. Evidence: benchmarks\raw\unity-demo\, benchmarks\results\unity-demo-dashboard.html =="
