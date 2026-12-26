param(
    [string]$OutputDirectory = (Join-Path $PSScriptRoot '..\generated-artifacts\fusion-windows')
)

$ErrorActionPreference = 'Stop'
$repository = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

if ($env:OS -ne 'Windows_NT') {
    throw 'A native Windows x64 machine is required to build this Windows package.'
}

$uv = Get-Command uv.exe -ErrorAction SilentlyContinue
if (-not $uv) {
    throw 'Install Python 3.13 and uv before building the Windows package.'
}

$output = if ([IO.Path]::IsPathRooted($OutputDirectory)) {
    [IO.Path]::GetFullPath($OutputDirectory)
} else {
    [IO.Path]::GetFullPath((Join-Path $repository $OutputDirectory))
}
$work = Join-Path $env:LOCALAPPDATA 'DecepticonFusion\build\pyinstaller'
$project = Join-Path $repository 'packages\decepticon-fusion'
$spec = Join-Path $project 'DecepticonFusion.spec'

New-Item -ItemType Directory -Path $output -Force | Out-Null
New-Item -ItemType Directory -Path $work -Force | Out-Null

Push-Location $repository
try {
    & $uv.Source sync --locked --python 3.13.18 --project $project --extra packaging
    if ($LASTEXITCODE -ne 0) {
        throw "Fusion packaging dependency setup failed with exit code $LASTEXITCODE."
    }

    & $uv.Source run --locked --python 3.13.18 --project $project --extra packaging pyinstaller `
        --noconfirm --clean --distpath $output --workpath $work $spec
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller failed with exit code $LASTEXITCODE."
    }

    $package = Join-Path $output 'DecepticonFusion'
    if (-not (Test-Path -LiteralPath (Join-Path $package 'DecepticonFusion.exe'))) {
        throw "Expected one-folder executable was not created at $package."
    }
    Write-Output $package
} finally {
    Pop-Location
}
