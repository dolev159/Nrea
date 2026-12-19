<#
Start NREA autopilot lanes, each in its own PowerShell window.
  powershell -ExecutionPolicy Bypass -File autopilot\start.ps1                      # all 4 lanes
  powershell -ExecutionPolicy Bypass -File autopilot\start.ps1 -Lanes core,ai-shield
#>
param([string[]]$Lanes = @('core', 'ai-shield', 'platforms', 'product'), [double]$Hours = 0)
$stop = Join-Path $PSScriptRoot 'STOP'
if (Test-Path $stop) { Remove-Item $stop }
foreach ($l in $Lanes) {
    Start-Process powershell -ArgumentList @('-NoExit', '-ExecutionPolicy', 'Bypass', '-File',
        (Join-Path $PSScriptRoot 'run.ps1'), '-Lane', $l, '-Hours', $Hours)
    Start-Sleep -Seconds 20   # stagger so lanes do not rebase at the same moment
}
