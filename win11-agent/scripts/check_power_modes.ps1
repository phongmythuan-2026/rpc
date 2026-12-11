$ErrorActionPreference = "Stop"

Write-Host "Checking supported power states and wake timers..."
powercfg.exe /a
if ($LASTEXITCODE -ne 0) {
    throw "powercfg /a failed with exit code $LASTEXITCODE"
}

Write-Host "`nConfigured wake timers:"
powercfg.exe /waketimers
if ($LASTEXITCODE -ne 0) {
    throw "powercfg /waketimers failed with exit code $LASTEXITCODE"
}
