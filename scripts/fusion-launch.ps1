param(
    [string]$HostAddr = "127.0.0.1",
    [int]$Port = 8765,
    [string]$Workspace = "",
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (-not $Workspace) {
    if ($env:LOCALAPPDATA) {
        $Workspace = Join-Path $env:LOCALAPPDATA 'DecepticonFusion'
    } else {
        $Workspace = Join-Path $HOME 'AppData\Local\DecepticonFusion'
    }
}

$uv = Get-Command uv.exe -ErrorAction SilentlyContinue
if (-not $uv) {
    throw 'Run scripts/setup-fusion-windows.ps1 first, and ensure uv is on PATH.'
}

$project = Join-Path $RepoRoot 'packages\decepticon-fusion'
$arguments = @(
    'run', '--locked', '--python', '3.13.18', '--project', $project,
    'decepticon-fusion', '--workspace', $Workspace,
    'serve', '--host', $HostAddr, '--port', "$Port"
)
if (-not $NoBrowser) {
    $arguments += '--open-browser'
}

Write-Host "Starting Decepticon Fusion on http://${HostAddr}:${Port} (workspace: $Workspace)"
Push-Location $RepoRoot
try {
    & $uv.Source @arguments
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
