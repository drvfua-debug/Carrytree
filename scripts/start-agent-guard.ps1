[CmdletBinding()]
param(
    [string]$DataDir = (Join-Path $env:LOCALAPPDATA 'AgentGuard'),
    [int]$StartupTimeoutSeconds = 20
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
$DataDir = [IO.Path]::GetFullPath($DataDir)
$ConfigFile = Join-Path $DataDir 'config.json'
$RuntimeDir = Join-Path $DataDir 'runtime'
$StopFile = Join-Path $RuntimeDir 'stop-watcher'

if (-not (Test-Path -LiteralPath $Python -PathType Leaf)) { throw 'Agent Guard virtual-environment Python was not found. Run the documented setup first.' }
if (-not (Test-Path -LiteralPath $ConfigFile -PathType Leaf)) { throw 'Agent Guard is not initialized. Run agent-guard init first.' }
if (-not (Test-Path -LiteralPath $RuntimeDir -PathType Container)) { throw 'Agent Guard runtime directory is missing.' }

function Get-GuardStatus {
    $Output = & $Python -m agent_guard.cli --data-dir $DataDir status --json 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'Could not read Agent Guard status.' }
    return ($Output -join "`n" | ConvertFrom-Json)
}

$Status = Get-GuardStatus
if ($Status.watcher.running) {
    Write-Output "Agent Guard watcher is already running (PID $($Status.watcher.pid))."
    exit 0
}

if (Test-Path -LiteralPath $StopFile) {
    Remove-Item -LiteralPath $StopFile -Force
}

$Arguments = "-m agent_guard.cli --data-dir `"$DataDir`" watch"
$Process = Start-Process -FilePath $Python -ArgumentList $Arguments -WorkingDirectory $ProjectRoot -WindowStyle Hidden -PassThru
$Deadline = [DateTime]::UtcNow.AddSeconds($StartupTimeoutSeconds)
do {
    Start-Sleep -Milliseconds 300
    $Status = Get-GuardStatus
    if ($Status.watcher.running) {
        Write-Output "Agent Guard watcher started (PID $($Status.watcher.pid))."
        exit 0
    }
    $Process.Refresh()
    if ($Process.HasExited) { throw 'Agent Guard watcher exited before its heartbeat became current.' }
} while ([DateTime]::UtcNow -lt $Deadline)

throw 'Agent Guard watcher did not report a current heartbeat before the startup timeout.'
