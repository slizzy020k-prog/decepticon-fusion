param()

$ErrorActionPreference = 'Stop'
$repository = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

if ($env:OS -ne 'Windows_NT') {
    throw 'This setup script is for Windows 11. It does not configure Replit hosting.'
}

$uv = Get-Command uv.exe -ErrorAction SilentlyContinue
if (-not $uv) {
    throw 'Install Python 3.13 and uv first, then rerun scripts/setup-fusion-windows.ps1.'
}

Push-Location $repository
try {
    & $uv.Source python install 3.13
    if ($LASTEXITCODE -ne 0) {
        throw "Python 3.13 setup failed with exit code $LASTEXITCODE."
    }

    & $uv.Source sync --locked --project (Join-Path $repository 'packages\decepticon-fusion')
    if ($LASTEXITCODE -ne 0) {
        throw "Fusion dependency setup failed with exit code $LASTEXITCODE."
    }

    & $uv.Source run --locked --project (Join-Path $repository 'packages\decepticon-fusion') decepticon-fusion status
    if ($LASTEXITCODE -ne 0) {
        throw "Fusion local startup check failed with exit code $LASTEXITCODE."
    }
} finally {
    Pop-Location
}
