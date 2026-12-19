# 60-second NREA CLI demo: scan -> protect --vm -> verify -> tamper FAIL.
# Works on Windows PowerShell 5+ with a built nrea.exe. No Node required.
[CmdletBinding()]
param(
    [string]$Nrea = "",
    [string]$Sample = ""
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
if (-not $Nrea) {
    $candidates = @(
        (Join-Path $Root "target\release\nrea.exe"),
        (Join-Path $Root "target\debug\nrea.exe")
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $Nrea = $candidate
            break
        }
    }
}
if (-not $Nrea) {
    $cmd = Get-Command nrea -ErrorAction SilentlyContinue
    if ($cmd) { $Nrea = $cmd.Source }
}
if (-not $Nrea) {
    throw "nrea binary not found. Build with: cargo build --release -p nrea-cli"
}
if (-not $Sample) {
    $Sample = Join-Path $Root "fixtures\quickstart"
}

$Work = Join-Path ([IO.Path]::GetTempPath()) ("nrea-quickstart-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $Work | Out-Null
# Resolve reparse points on every component so --sign-key sees a real path.
function Resolve-NreaRealPath([string]$Path) {
    $full = [System.IO.Path]::GetFullPath($Path)
    $root = [System.IO.Path]::GetPathRoot($full)
    $current = $root
    $rest = $full.Substring($root.Length).Trim([char[]]@('\', '/'))
    if (-not $rest) { return $full }
    foreach ($part in $rest.Split([char[]]@('\', '/'), [System.StringSplitOptions]::RemoveEmptyEntries)) {
        $current = Join-Path $current $part
        $item = Get-Item -LiteralPath $current -Force
        $guard = 0
        while (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $guard -lt 16) {
            $target = $item.Target
            if ($target -is [array]) { $target = $target[0] }
            if (-not $target) { break }
            if (-not [System.IO.Path]::IsPathRooted([string]$target)) {
                $target = Join-Path $item.Parent.FullName ([string]$target)
            }
            $current = [System.IO.Path]::GetFullPath([string]$target)
            $item = Get-Item -LiteralPath $current -Force
            $guard++
        }
    }
    return $current
}
$Work = Resolve-NreaRealPath $Work
try {
    Write-Host "== scan =="
    $scanJson = Join-Path $Work "scan.json"
    & $Nrea --no-config scan $Sample --json $scanJson
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1) {
        throw "scan failed with exit $LASTEXITCODE"
    }
    $report = Get-Content -LiteralPath $scanJson -Raw | ConvertFrom-Json
    Write-Host ("findings: " + $report.summary.total)
    if ([int]$report.summary.total -lt 1) {
        throw "expected at least one scan finding on the quickstart sample"
    }

    Write-Host "== keygen =="
    $key = Join-Path $Work "key.json"
    $pub = Join-Path $Work "pub.json"
    & $Nrea keygen --out $key --public-out $pub
    if ($LASTEXITCODE -ne 0) { throw "keygen failed" }

    Write-Host "== protect --vm =="
    $protected = Join-Path $Work "protected"
    & $Nrea --no-config protect $Sample --output $protected --vm --sign-key $key
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1) {
        throw "protect --vm failed with exit $LASTEXITCODE"
    }
    $module = Join-Path $protected "license.nreavm"
    if (-not (Test-Path -LiteralPath $module -PathType Leaf)) {
        throw "missing virtualized module license.nreavm"
    }
    if (Test-Path -LiteralPath (Join-Path $protected "license.nrea")) {
        throw "plaintext license.nrea was not stripped"
    }
    $moduleText = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($module))
    if ($moduleText.Contains("NREA-DEMO-LICENSE-KEY")) {
        throw "virtualized module still contains the plaintext license string"
    }

    Write-Host "== vm exec =="
    $granted = & $Nrea vm exec --module $module --entry license_ok --arg NREA-DEMO-LICENSE-KEY
    $denied = & $Nrea vm exec --module $module --entry license_ok --arg wrong
    if ($granted.Trim() -ne "true" -or $denied.Trim() -ne "false") {
        throw "virtualized license check did not match the unprotected oracle"
    }

    Write-Host "== verify =="
    & $Nrea verify $protected --public-key $pub --require-signature
    if ($LASTEXITCODE -ne 0) { throw "verify failed on the signed protected copy" }

    Write-Host "== tamper =="
    $bytes = [IO.File]::ReadAllBytes($module)
    $bytes[[int]($bytes.Length / 2)] = $bytes[[int]($bytes.Length / 2)] -bxor 0x01
    [IO.File]::WriteAllBytes($module, $bytes)
    & $Nrea verify $protected --public-key $pub --require-signature
    if ($LASTEXITCODE -eq 0) {
        throw "verify succeeded after a one-byte tamper"
    }
    Write-Host "tamper verify: FAIL (expected)"
    Write-Host "quickstart: PASS"
} finally {
    Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue
}
