#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PythonwPath,
    [string]$AgentPath,
    [ValidateRange(5, 120)]
    [int]$WakeIntervalMinutes = 15
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($AgentPath)) {
    $AgentPath = Join-Path $PSScriptRoot "..\power_agent.py"
}

if (-not (Test-Path -LiteralPath $PythonwPath -PathType Leaf)) {
    throw "pythonw.exe not found: $PythonwPath"
}
$resolvedAgentPath = (Resolve-Path -LiteralPath $AgentPath).Path
$workingDirectory = Split-Path -Parent $resolvedAgentPath

$daemonAction = New-ScheduledTaskAction `
    -Execute $PythonwPath `
    -Argument "`"$resolvedAgentPath`" --mode=daemon" `
    -WorkingDirectory $workingDirectory
$daemonTrigger = New-ScheduledTaskTrigger -AtLogOn
$daemonSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 0)
$principal = New-ScheduledTaskPrincipal `
    -UserId "$env:USERDOMAIN\$env:USERNAME" `
    -LogonType Interactive `
    -RunLevel Highest
Register-ScheduledTask `
    -TaskName "PowerAgent_Daemon" `
    -Action $daemonAction `
    -Trigger $daemonTrigger `
    -Settings $daemonSettings `
    -Principal $principal `
    -Description "Runs the authorized remote power agent while this Windows user is signed in." `
    -Force | Out-Null

$wakeAction = New-ScheduledTaskAction `
    -Execute $PythonwPath `
    -Argument "`"$resolvedAgentPath`" --mode=wake-check" `
    -WorkingDirectory $workingDirectory
$wakeTrigger = New-ScheduledTaskTrigger -Daily -At "12:00AM"
$wakeTrigger.Repetition = New-CimInstance `
    -Namespace root/Microsoft/Windows/TaskScheduler `
    -ClassName MSFT_TaskRepetitionPattern `
    -ClientOnly `
    -Property @{
        Interval = "PT$($WakeIntervalMinutes)M"
        Duration = "PT23H59M"
        StopAtDurationEnd = $false
    }
$wakeSettings = New-ScheduledTaskSettingsSet `
    -WakeToRun `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 5) `
    -StartWhenAvailable
Register-ScheduledTask `
    -TaskName "PowerAgent_WakeSchedule" `
    -Action $wakeAction `
    -Trigger $wakeTrigger `
    -Settings $wakeSettings `
    -Principal $principal `
    -Description "Wakes this Windows computer on a timer to check its authorized power state." `
    -Force | Out-Null

Write-Host "Registered PowerAgent_Daemon and PowerAgent_WakeSchedule."
Write-Host "Verify Wake Timers are enabled in Windows Power Options and test on this machine."
