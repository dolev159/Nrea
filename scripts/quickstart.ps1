# 60-second CLI demo on the bundled sample game: scan -> protect --vm -> verify -> tamper FAIL.
[CmdletBinding()]
param(
    [string]$Nrea = ""
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
if (-not $Nrea) {
    $release = Join-Path $Root "target\release\nrea.exe"
    $debug = Join-Path $Root "target\debug\nrea.exe"
    if (Test-Path -LiteralPath $release) { $Nrea = $release }
    elseif (Test-Path -LiteralPath $debug) { $Nrea = $debug }
    elseif (Get-Command nrea -ErrorAction SilentlyContinue) { $Nrea = (Get-Command nrea).Source }
    else { throw "nrea binary not found. Build with: cargo build --release -p nrea-cli" }
}

$Sample = Join-Path $Root "fixtures\sample-game"
$Work = Join-Path ([IO.Path]::GetTempPath()) ("nrea-quickstart-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $Work | Out-Null
try {
    Write-Host "== nrea quickstart on fixtures/sample-game =="
    Write-Host ""
    Write-Host "$ nrea scan fixtures/sample-game"
    & $Nrea --no-config scan $Sample --json (Join-Path $Work "scan.json")
    if ($LASTEXITCODE -ne 1) { throw "expected scan to report findings (exit 1), got $LASTEXITCODE" }
    $report = Get-Content -LiteralPath (Join-Path $Work "scan.json") -Raw | ConvertFrom-Json
    Write-Host ("findings: {0}  complete: {1}" -f $report.summary.total, $report.completeness.complete)

    Write-Host ""
    Write-Host "$ nrea keygen --out private.json --public-out public.json"
    & $Nrea --no-config keygen --out (Join-Path $Work "private.json") --public-out (Join-Path $Work "public.json") | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "keygen failed" }

    Write-Host ""
    Write-Host "$ nrea protect fixtures/sample-game --output protected --vm --sign-key private.json"
    & $Nrea --no-config protect $Sample --output (Join-Path $Work "protected") --vm --sign-key (Join-Path $Work "private.json")
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1) { throw "protect --vm failed with exit $LASTEXITCODE" }
    if (-not (Test-Path -LiteralPath (Join-Path $Work "protected\logic\license.nrea.nreavm"))) {
        throw "virtualized license module missing"
    }
    if (Test-Path -LiteralPath (Join-Path $Work "protected\logic\license.nrea")) {
        throw "plaintext license source was not replaced"
    }

    Write-Host ""
    Write-Host "$ nrea vm run protected/logic/license.nrea.nreavm --func check_license --arg 424242 --public-key public.json"
    $result = & $Nrea --no-config vm run (Join-Path $Work "protected\logic\license.nrea.nreavm") --func check_license --arg 424242 --public-key (Join-Path $Work "public.json")
    if ($LASTEXITCODE -ne 0) { throw "vm run failed" }
    Write-Host "check_license(424242) = $result"
    if ("$result".Trim() -ne "1") { throw "unexpected VM result: $result" }

    Write-Host ""
    Write-Host "$ nrea verify protected --public-key public.json --require-signature"
    & $Nrea --no-config verify (Join-Path $Work "protected") --public-key (Join-Path $Work "public.json") --require-signature
    if ($LASTEXITCODE -ne 0) { throw "verify failed" }

    Write-Host ""
    Write-Host "$ flip one byte in protected/game.dat"
    $target = Join-Path $Work "protected\game.dat"
    $bytes = [IO.File]::ReadAllBytes($target)
    $bytes[0] = $bytes[0] -bxor 0x01
    [IO.File]::WriteAllBytes($target, $bytes)

    Write-Host ""
    Write-Host "$ nrea verify protected --public-key public.json --require-signature"
    & $Nrea --no-config verify (Join-Path $Work "protected") --public-key (Join-Path $Work "public.json") --require-signature
    if ($LASTEXITCODE -eq 0) { throw "tamper was not detected" }
    Write-Host "tamper detected (exit $LASTEXITCODE)"
    Write-Host ""
    Write-Host "QUICKSTART: PASS"
} finally {
    if (Test-Path -LiteralPath $Work) { Remove-Item -LiteralPath $Work -Recurse -Force }
}
