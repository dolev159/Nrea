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

$env:DOTNET_CLI_TELEMETRY_OPTOUT = "1"
$env:DOTNET_NOLOGO = "1"
$env:MSBUILDDISABLENODEREUSE = "1"
$env:UseSharedCompilation = "false"

$demoProject = Join-Path $here "NreaVerifierDemo.csproj"
$demoDll = Join-Path (Join-Path (Join-Path $here "bin") "Release") (Join-Path "net10.0" "NreaVerifierDemo.dll")
$buildOutput = & dotnet build $demoProject -c Release --nologo 2>&1
if ($LASTEXITCODE -ne 0) {
    $buildOutput | Out-Host
    throw "dotnet build failed with exit $LASTEXITCODE"
}

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("nrea-dotnet-verify-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Invoke-Demo {
    param([string[]]$DemoArgs)
    & dotnet $demoDll @DemoArgs | Out-Host
    return $LASTEXITCODE
}

function Copy-Artifact {
    param([string]$Name)
    $dest = Join-Path $tmp $Name
    Copy-Item -Recurse -Path $artifact -Destination $dest
    return $dest
}

try {
    $src = Join-Path $tmp "src"
    New-Item -ItemType Directory -Path $src | Out-Null
    [IO.File]::WriteAllText((Join-Path $src "app.txt"), "hello nrea", $utf8NoBom)
    $key = Join-Path $tmp "key.json"
    $pub = Join-Path $tmp "pub.json"
    $artifact = Join-Path $tmp "artifact"

    & $nrea keygen --out $key --public-out $pub | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "keygen failed" }
    $pubHex = (Get-Content $pub -Raw | ConvertFrom-Json).public_key
    & $nrea protect $src --output $artifact --sign-key $key | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "protect failed" }

    $code = Invoke-Demo @($artifact)
    if ($code -ne 0) { throw "expected valid artifact to pass integrity checks, got exit $code" }
    Write-Host "PASS: valid artifact verified for integrity"

    $code = Invoke-Demo @($artifact, "--require-signature")
    if ($code -ne 1) { throw "expected mandatory verification without callback to fail, got exit $code" }
    Write-Host "PASS: signature presence alone cannot authenticate a publisher"

    # Reformat the manifest (compact JSON, reordered keys/files, consistent counts, unknown field):
    # canonical bytes are unchanged, so the signature hash check must still pass.
    $reformatted = Copy-Artifact "reformatted"
    $manifestPath = Join-Path $reformatted "nrea-manifest.json"
    $manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json
    $rec = $manifest.files[0]
    $compact = '{"files":[{"sha256":"' + $rec.sha256 + '","size":' + $rec.size + ',"path":"' + $rec.path + '"}],"extra_unknown_field":true,"total_bytes":' + $manifest.total_bytes + ',"file_count":' + $manifest.file_count + ',"algorithm":"sha256","schema_version":"1.0"}'
    [IO.File]::WriteAllText($manifestPath, $compact, $utf8NoBom)
    $code = Invoke-Demo @($reformatted, "--require-signature")
    if ($code -ne 1) { throw "expected mandatory verification of reformatted manifest without callback to fail, got exit $code" }
    $code = Invoke-Demo @($reformatted)
    if ($code -ne 0) { throw "expected reformatted manifest to verify over canonical bytes, got exit $code" }
    Write-Host "PASS: reformatted manifest verified over canonical bytes"

    # Changing a canonical manifest field changes canonical bytes and must fail the signature hash.
    $tamperedManifest = Copy-Artifact "tampered-manifest"
    $manifestPath = Join-Path $tamperedManifest "nrea-manifest.json"
    $text = [IO.File]::ReadAllText($manifestPath)
    $manifest = $text | ConvertFrom-Json
    $first = if ($manifest.files[0].sha256[0] -eq '0') { '1' } else { '0' }
    $newSha = $first + $manifest.files[0].sha256.Substring(1)
    $text = $text.Replace($manifest.files[0].sha256, $newSha)
    [IO.File]::WriteAllText($manifestPath, $text, $utf8NoBom)
    $code = Invoke-Demo @($tamperedManifest)
    if ($code -ne 1) { throw "expected tampered canonical field to fail with exit 1, got $code" }
    Write-Host "PASS: tampered canonical manifest field detected"

    $tamperedFile = Copy-Artifact "tampered-file"
    [IO.File]::WriteAllText((Join-Path $tamperedFile "app.txt"), "tampered", $utf8NoBom)
    $code = Invoke-Demo @($tamperedFile)
    if ($code -ne 1) { throw "expected tampered artifact to fail with exit 1, got $code" }
    Write-Host "PASS: tampered artifact detected"

    $extra = Copy-Artifact "extra-file"
    [IO.File]::WriteAllText((Join-Path $extra "extra.dll"), "unexpected", $utf8NoBom)
    $code = Invoke-Demo @($extra, "--json")
    if ($code -ne 1) { throw "expected unexpected file to fail with exit 1, got $code" }
    Write-Host "PASS: unexpected file detected"

    # A trusted key without an Ed25519 callback must fail closed (no fake verification).
    $code = Invoke-Demo @($artifact, "--public-key", $pubHex, "--require-signature")
    if ($code -ne 1) { throw "expected trusted key without callback to fail closed with exit 1, got $code" }
    Write-Host "PASS: trusted key without Ed25519 callback fails closed"
}
finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
