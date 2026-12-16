# Rebuilds fixtures/electron-demo/resources/app.asar from app-src/.
# Synthetic fixture only: no Electron binary or runtime is needed.
# Idempotent: packing the same app-src produces the same archive bytes.
# Usage (from repo root): powershell -ExecutionPolicy Bypass -File fixtures/electron-demo/build-asar.ps1
$ErrorActionPreference = "Stop"
$fixtureDir = $PSScriptRoot
$repoRoot = Split-Path -Parent (Split-Path -Parent $fixtureDir)
$asarDir = Join-Path $repoRoot "tools\electron-asar"
$asarModule = Join-Path $asarDir "node_modules\@electron\asar\lib\asar.js"

if (-not (Test-Path $asarModule)) {
    Write-Host "== install @electron/asar (npm ci --prefix tools/electron-asar) =="
    & npm ci --prefix $asarDir --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) { throw "npm ci failed with exit code $LASTEXITCODE" }
}

$src = Join-Path $fixtureDir "app-src"
$outDir = Join-Path $fixtureDir "resources"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$out = Join-Path $outDir "app.asar"

& node (Join-Path $asarDir "asar-cli.mjs") pack $src $out
if ($LASTEXITCODE -ne 0) { throw "asar pack failed with exit code $LASTEXITCODE" }

$hash = (Get-FileHash -Algorithm SHA256 -Path $out).Hash.ToLowerInvariant()
$size = (Get-Item $out).Length
Write-Host "built resources/app.asar ($size bytes, sha256 $hash)"
