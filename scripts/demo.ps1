# Quick end-to-end NREA showcase on the first-party .NET synthetic fixture.
# Usage (from repo root):  powershell -ExecutionPolicy Bypass -File scripts/demo.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

Write-Host "== 1. build NREA =="
cargo build --release -p nrea-cli
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
$nrea = (Resolve-Path "target\release\nrea.exe").Path

Write-Host "== 2. build first-party .NET demo (baseline release) =="
& powershell -ExecutionPolicy Bypass -File "fixtures\dotnet-demo\build.ps1"
if ($LASTEXITCODE -ne 0) { throw "dotnet demo build failed" }
$release = Join-Path $root "fixtures\dotnet-demo\artifacts\release"

$work = Join-Path $env:TEMP ("nrea-demo-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $work | Out-Null
$out = Join-Path $work "protected"
$key = Join-Path $work "signing-key.json"
$pub = Join-Path $work "public-key.json"

try {
    Write-Host "== 3. baseline works =="
    & "$release\Nrea.Demo.exe" --self-test
    if ($LASTEXITCODE -ne 0) { throw "baseline self-test failed" }

    Write-Host "== 4. NREA discovers exposure =="
    & $nrea scan $release --json "$work\scan.json" --html "$work\scan.html"
    Write-Host "(scan exit code $LASTEXITCODE - 1 means policy findings were found)"

    Write-Host "== 5. NREA plans protection (dry-run, zero output/archive writes) =="
    & $nrea protect $release --output $out --dry-run
    if (Test-Path $out) { throw "dry-run wrote files" }

    Write-Host "== 6. generate signing key and protect into staging =="
    & $nrea keygen --out $key --public-out $pub
    & $nrea protect $release --output $out --profile standard --sign-key $key --json "$work\protect.json" --html "$work\protect.html"
    if ($LASTEXITCODE -gt 1) { throw "protect failed" }
    Write-Host "(protect exit code $LASTEXITCODE - 1 means high findings remain that need a code change, as reported)"

    Write-Host "== 7. protected application still works =="
    & "$out\Nrea.Demo.exe" --self-test
    if ($LASTEXITCODE -ne 0) { throw "protected self-test failed" }

    Write-Host "== 8. verify integrity and signature, then attest provenance =="
    & $nrea verify $out --public-key $pub --json "$work\verify.json"
    if ($LASTEXITCODE -ne 0) { throw "verify failed" }
    & $nrea attest $out --sign-key $key --json "$work\provenance.json"
    if ($LASTEXITCODE -ne 0) { throw "attest failed" }
    & $nrea verify $out --provenance --public-key $pub --provenance-json "$work\verify-provenance.json" --json "$work\verify.json"
    if ($LASTEXITCODE -ne 0) { throw "provenance verify failed" }

    Write-Host "== 9. controlled tampering is detected =="
    Copy-Item -Recurse $out "$work\tampered"
    Add-Content -Path "$work\tampered\Nrea.Demo.runtimeconfig.json" -Value " "
    & $nrea verify "$work\tampered" --public-key $pub --json "$work\verify-tampered.json"
    Write-Host "(tampered verify exit code $LASTEXITCODE - 1 means tampering was detected)"

    Write-Host "== 10. compare, benchmark, AI Shield =="
    & $nrea compare $release $out --json "$work\compare.json"
    & $nrea benchmark $out --command "`"$out\Nrea.Demo.exe`" --self-test" --runs 5 --json "$work\bench.json"
    & $nrea ai benchmark $release --protected $out --tasks benchmarks\tasks\dotnet-demo.json --json "$work\ai.json"
    & $nrea report --input "$work\scan.json" --format html --output "$work\dashboard.html" --protect "$work\protect.json" --compare "$work\compare.json" --verify "$work\verify.json" --benchmark "$work\bench.json" --ai "$work\ai.json"
    Write-Host "Reports written to: $work"
    Write-Host "Open: $work\dashboard.html"
} finally {
    Write-Host "Temp workspace kept for inspection: $work"
}
