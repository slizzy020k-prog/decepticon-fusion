param()

$ErrorActionPreference = 'Stop'
$repository = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

if ($env:OS -ne 'Windows_NT') {
    throw 'This setup script is for Windows 11. It does not configure Replit hosting.'
}

$uv = Get-Command uv.exe -ErrorAction SilentlyContinue
if (-not $uv) {
    throw 'Install uv 0.13.14 or newer, then rerun scripts/setup-fusion-windows.ps1. The script installs Python 3.13.18.'
}

Push-Location $repository
try {
    Write-Host 'Preparing Decepticon Fusion for local use. No model weights or cloud services are installed.'
    & $uv.Source python install 3.13.18
    if ($LASTEXITCODE -ne 0) {
        throw "Python 3.13.18 setup failed with exit code $LASTEXITCODE."
    }

    & $uv.Source sync --locked --python 3.13.18 `
        --project (Join-Path $repository 'packages\decepticon-fusion')
    if ($LASTEXITCODE -ne 0) {
        throw "Fusion dependency setup failed with exit code $LASTEXITCODE."
    }

    & $uv.Source run --locked --python 3.13.18 `
        --project (Join-Path $repository 'packages\decepticon-fusion') `
        decepticon-fusion status
    if ($LASTEXITCODE -ne 0) {
        throw "Fusion local startup check failed with exit code $LASTEXITCODE."
    }
    Write-Host 'Setup complete. Run scripts/fusion-launch.ps1 to open the loopback dashboard.'
    Write-Host 'Install and start a local inference provider separately if you want to run model requests.'
} finally {
    Pop-Location
}
