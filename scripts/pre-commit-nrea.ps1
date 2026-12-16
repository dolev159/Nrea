# Read-only NREA pre-commit gate for Windows PowerShell.
#
# Runs `nrea scan` against a directory without -Json/-Sarif/-Html outputs and
# never calls protect/harden, so source files are not modified.
#
# Exit codes: 0 = pass, 1 = findings at/above threshold, 2 = usage/IO error.
[CmdletBinding()]
param(
    [string]$Path = $(if ($env:NREA_PRECOMMIT_PATH) { $env:NREA_PRECOMMIT_PATH } else { "." }),
    [string]$Profile = $(if ($env:NREA_PRECOMMIT_PROFILE) { $env:NREA_PRECOMMIT_PROFILE } else { "standard" }),
    [string]$FailOn = $(if ($env:NREA_PRECOMMIT_FAIL_ON) { $env:NREA_PRECOMMIT_FAIL_ON } else { "high" }),
    [string]$Baseline = $(if ($env:NREA_PRECOMMIT_BASELINE) { $env:NREA_PRECOMMIT_BASELINE } else { "" }),
    [string]$Nrea = $(if ($env:NREA_BIN) { $env:NREA_BIN } else { "nrea" })
)

$ErrorActionPreference = "Continue"

$command = Get-Command -Name $Nrea -ErrorAction SilentlyContinue
if (-not $command) {
    Write-Error "nrea pre-commit: $Nrea was not found on PATH. Install NREA or pass -Nrea / set NREA_BIN."
    exit 2
}

if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
    Write-Error "nrea pre-commit: scan path is not a directory: $Path"
    exit 2
}

$scanArgs = @("scan", $Path, "--profile", $Profile, "--fail-on", $FailOn)
if ($Baseline -ne "") {
    $scanArgs += @("--baseline", $Baseline)
}
& $Nrea @scanArgs
$status = $LASTEXITCODE

if ($status -eq 0) {
    Write-Host "nrea pre-commit: PASS (no findings at or above $FailOn in $Path, profile $Profile)"
    exit 0
}
if ($status -eq 1) {
    [Console]::Error.WriteLine("nrea pre-commit: FAIL (findings at or above $FailOn in $Path, profile $Profile). Fix the findings or adjust the gate with -FailOn / NREA_PRECOMMIT_FAIL_ON. The scan was read-only; no files were modified.")
    exit 1
}

[Console]::Error.WriteLine("nrea pre-commit: ERROR (nrea scan exited $status; usage or IO error)")
exit $status
