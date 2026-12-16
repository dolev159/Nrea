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

# Normalize text files to LF in a temporary copy so the archive bytes are identical
# regardless of git core.autocrlf / Windows CRLF checkout settings.
$normDir = Join-Path ([IO.Path]::GetTempPath()) ("nrea-asar-src-" + [guid]::NewGuid().ToString("N"))
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
try {
    Get-ChildItem -Path $src -Recurse -File | ForEach-Object {
        $rel = $_.FullName.Substring($src.Length).TrimStart('\', '/')
        $dest = Join-Path $normDir $rel
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null
        $text = [IO.File]::ReadAllText($_.FullName, [Text.Encoding]::UTF8)
        $text = $text.Replace("`r`n", "`n").Replace("`r", "`n")
        [IO.File]::WriteAllText($dest, $text, $utf8NoBom)
    }
    & node (Join-Path $asarDir "asar-cli.mjs") pack $normDir $out
    if ($LASTEXITCODE -ne 0) { throw "asar pack failed with exit code $LASTEXITCODE" }
} finally {
    if (Test-Path $normDir) { Remove-Item -Recurse -Force $normDir }
}

$hash = (Get-FileHash -Algorithm SHA256 -Path $out).Hash.ToLowerInvariant()
$size = (Get-Item $out).Length
Write-Host "built resources/app.asar ($size bytes, sha256 $hash)"
