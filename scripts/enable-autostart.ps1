[CmdletBinding()]
param([string]$DataDir = (Join-Path $env:LOCALAPPDATA 'AgentGuard'))

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
$StartScript = Join-Path $PSScriptRoot 'start-agent-guard.ps1'
$DataDir = [IO.Path]::GetFullPath($DataDir)
$TaskName = 'AgentGuardWatcher'

if (-not (Test-Path -LiteralPath $Python -PathType Leaf)) { throw 'Agent Guard virtual-environment Python was not found. Run the documented setup first.' }
if (-not (Test-Path -LiteralPath (Join-Path $DataDir 'config.json') -PathType Leaf)) { throw 'Initialize Agent Guard before enabling autostart.' }

$PowerShellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$EscapedScript = $StartScript.Replace('"', '\"')
$EscapedDataDir = $DataDir.Replace('"', '\"')
$ArgumentText = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$EscapedScript`" -DataDir `"$EscapedDataDir`""
$Action = New-ScheduledTaskAction -Execute $PowerShellExe -Argument $ArgumentText -WorkingDirectory $ProjectRoot
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$Principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
$Settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 12)
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Description 'Start the explicitly configured local Agent Guard watcher at sign-in.' -Force | Out-Null
Write-Output 'Agent Guard watcher autostart is enabled for the current user. The watcher will start at the next sign-in.'
