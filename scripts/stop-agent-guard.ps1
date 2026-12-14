[CmdletBinding()]
param(
    [string]$DataDir = (Join-Path $env:LOCALAPPDATA 'AgentGuard'),
    [int]$ShutdownTimeoutSeconds = 300
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
$DataDir = [IO.Path]::GetFullPath($DataDir)
$RuntimeDir = Join-Path $DataDir 'runtime'
$StopFile = Join-Path $RuntimeDir 'stop-watcher'

if (-not (Test-Path -LiteralPath $Python -PathType Leaf)) { throw 'Agent Guard virtual-environment Python was not found.' }
if (-not (Test-Path -LiteralPath $RuntimeDir -PathType Container)) { throw 'Agent Guard runtime directory was not found.' }
$RuntimeItem = Get-Item -LiteralPath $RuntimeDir -Force
if (($RuntimeItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Agent Guard runtime directory may not be a reparse point.' }

function Get-GuardStatus {
    $Output = & $Python -m agent_guard.cli --data-dir $DataDir status --json 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'Could not read Agent Guard status.' }
    return ($Output -join "`n" | ConvertFrom-Json)
}

$Status = Get-GuardStatus
if (-not $Status.watcher.running) {
    Write-Output 'Agent Guard watcher is not running.'
    exit 0
}

if (Test-Path -LiteralPath $StopFile) {
    $StopItem = Get-Item -LiteralPath $StopFile -Force
    if (($StopItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Stop signal may not be a reparse point.' }
    Remove-Item -LiteralPath $StopFile -Force
}
[IO.File]::WriteAllText($StopFile, "stop`n", [Text.UTF8Encoding]::new($false))

$Deadline = [DateTime]::UtcNow.AddSeconds($ShutdownTimeoutSeconds)
do {
    Start-Sleep -Milliseconds 500
    $Status = Get-GuardStatus
    if (-not $Status.watcher.running) {
        Write-Output 'Agent Guard watcher stopped after completing active work.'
        exit 0
    }
} while ([DateTime]::UtcNow -lt $Deadline)

throw 'Agent Guard is still completing active work. Check local status and try again later.'
