param(
    [string]$Workspace = ".decepticon-fusion",
    [string]$HostAddr = "127.0.0.1",
    [int]$Port = 8765
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$env:PYTHONPATH = "$RepoRoot\packages\decepticon-core;$RepoRoot\packages\decepticon-fusion"

Write-Host "Starting Decepticon Fusion Dashboard on http://${HostAddr}:${Port} (workspace: $Workspace)"
python "$RepoRoot\packages\decepticon\decepticon\cli\fusion.py" --workspace $Workspace serve --host $HostAddr --port $Port
