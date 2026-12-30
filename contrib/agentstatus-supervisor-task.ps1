# Register and start a Windows Task Scheduler task for the agentstatus
# supervisor. Run in an elevated PowerShell prompt for the default at-startup
# task (LogonType S4U, runs whether the user is logged on or not). Use
# -AtLogon when only an interactive-logon task is desired.
#
# ASCII only; no external dependencies beyond built-in Windows PowerShell.
[CmdletBinding()]
param(
    [string]$Binary = "C:\Program Files\agentstatus\agentstatus.exe",
    [string]$ConfigDir = "C:\ProgramData\agentstatus\agents",
    [string]$RuntimeDir = "C:\agentstatus\runtime",
    [string]$TaskName = "agentstatus-supervisor",
    [switch]$AtLogon
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $Binary -PathType Leaf)) {
    throw "agentstatus binary not found: $Binary"
}
$Binary = (Resolve-Path -LiteralPath $Binary).Path

$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$argLine = 'supervise --config-dir "{0}" --runtime-dir "{1}"' -f $ConfigDir, $RuntimeDir

$action = New-ScheduledTaskAction -Execute $Binary -Argument $argLine
$settings = New-ScheduledTaskSettingsSet `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -MultipleInstances IgnoreNew `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1)

if ($AtLogon) {
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
    $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
} else {
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType S4U -RunLevel Limited
}

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger $trigger `
    -Principal $principal `
    -Settings $settings `
    -Force | Out-Null

Start-ScheduledTask -TaskName $TaskName
Write-Host "Registered and started scheduled task '$TaskName' as $user."
Write-Host "Runtime directory: $RuntimeDir"
Write-Host "Restrict its NTFS ACL to $user, SYSTEM and Administrators (see README)."
