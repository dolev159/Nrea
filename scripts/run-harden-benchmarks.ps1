# Executable-code hardening benchmarks: JavaScript (Terser, javascript-obfuscator) and .NET (Obfuscar).
# Writes raw evidence under benchmarks/raw/ and dashboards under benchmarks/results/.
# Requires: node + tools/js-hardening (npm install), dotnet + tools/.tools/obfuscar (Obfuscar.GlobalTool 3.0.2).
# Usage (from repo root): powershell -ExecutionPolicy Bypass -File scripts/run-harden-benchmarks.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Invoke-Cmd {
    param([string]$Exe, [string[]]$CmdArgs, [switch]$AllowNonZero)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $Exe @CmdArgs 2>&1 | ForEach-Object { Write-Host "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($code -ne 0 -and -not $AllowNonZero) { throw "$Exe $($CmdArgs -join ' ') failed with exit code $code" }
    return $code
}

Write-Host "== build nrea (release) =="
Invoke-Cmd "cargo" @("build", "--release", "-p", "nrea-cli") | Out-Null
$nrea = (Resolve-Path "target\release\nrea.exe").Path
if (-not (Test-Path "tools\js-hardening\node_modules\terser\bin\terser")) { throw "Run npm install in tools/js-hardening first" }
if (-not (Test-Path "tools\.tools\obfuscar\obfuscar.console.exe")) { throw "Install Obfuscar.GlobalTool 3.0.2 into tools/.tools/obfuscar first" }

function Invoke-Nrea {
    param([string[]]$NreaArgs, [switch]$AllowGate)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $nrea @NreaArgs 2>&1 | ForEach-Object { Write-Host "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($code -ne 0 -and -not ($AllowGate -and $code -eq 1)) { throw "nrea $($NreaArgs -join ' ') failed with exit code $code" }
    return $code
}

$work = Join-Path $env:TEMP ("nrea-harden-bench-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force $work | Out-Null
$jsRaw = Join-Path $root "benchmarks\raw\js-protect-demo"
$dnRaw = Join-Path $root "benchmarks\raw\dotnet-demo-obfuscated"
New-Item -ItemType Directory -Force -Path $jsRaw, $dnRaw, "benchmarks\results" | Out-Null

try {
    # ---------------- JavaScript ----------------
    Write-Host "== JavaScript executable hardening =="
    $jsSrc = Join-Path $root "fixtures\js-protect-demo\release"
    $jsTest = Join-Path $root "fixtures\js-protect-demo\test.js"
    $jsBaseCmd = "node `"$jsTest`" `"$jsSrc\app.js`""
    $null = Invoke-Nrea -AllowGate -NreaArgs @("scan", $jsSrc, "--json", "$jsRaw\scan-baseline.json")
    $null = Invoke-Nrea -NreaArgs @("benchmark", $jsSrc, "--command", $jsBaseCmd, "--runs", "10", "--json", "$jsRaw\benchmark-baseline.json")
    & node $jsTest "$jsSrc\app.js" > "$jsRaw\functional-baseline.txt"; if ($LASTEXITCODE -ne 0) { throw "baseline JS self-test failed" }

    foreach ($variant in @(
        @{ Name = "terser"; Adapter = "js-terser" },
        @{ Name = "obfuscator"; Adapter = "js-obfuscator" }
    )) {
        $out = Join-Path $work ("js-" + $variant.Name)
        $null = Invoke-Nrea -NreaArgs @("harden", $jsSrc, "--output", $out, "--adapter", $variant.Adapter, "--target", "app.js", "--tool-dir", "tools\js-hardening", "--json", "$jsRaw\harden-$($variant.Name).json")
        & node $jsTest "$out\app.js" > "$jsRaw\functional-$($variant.Name).txt"; if ($LASTEXITCODE -ne 0) { throw "$($variant.Name) JS self-test failed" }
        $null = Invoke-Nrea -NreaArgs @("verify", $out, "--json", "$jsRaw\verify-$($variant.Name).json")
        $null = Invoke-Nrea -NreaArgs @("benchmark", $out, "--command", "node `"$jsTest`" `"$out\app.js`"", "--runs", "10", "--json", "$jsRaw\benchmark-$($variant.Name).json")
        $null = Invoke-Nrea -AllowGate -NreaArgs @("scan", $out, "--json", "$jsRaw\scan-$($variant.Name).json")
        $null = Invoke-Nrea -NreaArgs @("compare", $jsSrc, $out, "--json", "$jsRaw\compare-$($variant.Name).json")
    }
    $null = Invoke-Nrea -NreaArgs @(
        "report", "--input", "$jsRaw\scan-baseline.json", "--format", "html",
        "--output", "benchmarks\results\js-protect-demo-dashboard.html",
        "--compare", "$jsRaw\compare-obfuscator.json",
        "--benchmark", "$jsRaw\benchmark-obfuscator.json"
    )

    # ---------------- .NET ----------------
    Write-Host "== .NET executable hardening =="
    & powershell -ExecutionPolicy Bypass -File "fixtures\dotnet-demo\build.ps1" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "dotnet fixture build failed" }
    $dnSrc = Join-Path $root "fixtures\dotnet-demo\artifacts\release"
    $protected = Join-Path $work "dotnet-protected"
    $obf = Join-Path $work "dotnet-obfuscated"
    $null = Invoke-Nrea -AllowGate -NreaArgs @("protect", $dnSrc, "--output", $protected, "--json", "$dnRaw\protect.json")
    $null = Invoke-Nrea -NreaArgs @("verify", $protected, "--json", "$dnRaw\verify-protected.json")
    $null = Invoke-Nrea -NreaArgs @("benchmark", $protected, "--command", "`"$protected\Nrea.Demo.exe`" --self-test", "--runs", "10", "--json", "$dnRaw\benchmark-protected.json")
    & "$protected\Nrea.Demo.exe" --self-test > "$dnRaw\functional-protected.txt"; if ($LASTEXITCODE -ne 0) { throw "protected dotnet self-test failed" }
    Invoke-Cmd "python" @("scripts\analyze-dotnet-metadata.py", "$protected\Nrea.Demo.dll", "--out", "$dnRaw\metadata-protected.json") | Out-Null

    $null = Invoke-Nrea -NreaArgs @("harden", $protected, "--output", $obf, "--adapter", "dotnet-obfuscar", "--target", "Nrea.Demo.dll", "--tool-dir", "tools\.tools\obfuscar", "--json", "$dnRaw\harden-obfuscar.json")
    $null = Invoke-Nrea -NreaArgs @("verify", $obf, "--json", "$dnRaw\verify-obfuscated.json")
    $null = Invoke-Nrea -NreaArgs @("benchmark", $obf, "--command", "`"$obf\Nrea.Demo.exe`" --self-test", "--runs", "10", "--json", "$dnRaw\benchmark-obfuscated.json")
    & "$obf\Nrea.Demo.exe" --self-test > "$dnRaw\functional-obfuscated.txt"; if ($LASTEXITCODE -ne 0) { throw "obfuscated dotnet self-test failed" }
    Invoke-Cmd "python" @("scripts\analyze-dotnet-metadata.py", "$obf\Nrea.Demo.dll", "--out", "$dnRaw\metadata-obfuscated.json") | Out-Null
    $null = Invoke-Nrea -AllowGate -NreaArgs @("scan", $obf, "--json", "$dnRaw\scan-obfuscated.json")
    $null = Invoke-Nrea -NreaArgs @("compare", $protected, $obf, "--json", "$dnRaw\compare-obfuscated.json")
    $null = Invoke-Nrea -NreaArgs @(
        "report", "--input", "$dnRaw\scan-obfuscated.json", "--format", "html",
        "--output", "benchmarks\results\dotnet-demo-obfuscated-dashboard.html",
        "--compare", "$dnRaw\compare-obfuscated.json",
        "--verify", "$dnRaw\verify-obfuscated.json",
        "--benchmark", "$dnRaw\benchmark-obfuscated.json"
    )
    Write-Host "== harden benchmarks done =="
} finally {
    if (Test-Path $work) { Remove-Item -Recurse -Force $work }
}
