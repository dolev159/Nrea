# Ask every autopilot lane to stop after its current iteration (nothing is killed).
New-Item -ItemType File -Force -Path (Join-Path $PSScriptRoot 'STOP') | Out-Null
Write-Host 'STOP requested: each lane exits after its current iteration.'
