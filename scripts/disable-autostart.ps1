[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$TaskName = 'AgentGuardWatcher'
$Task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($null -eq $Task) {
    Write-Output 'Agent Guard watcher autostart is not enabled.'
    exit 0
}
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
Write-Output 'Agent Guard watcher autostart is disabled. A running watcher is unaffected.'
