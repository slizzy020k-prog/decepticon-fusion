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

    $contents = @(
        @{
            Source = Join-Path $repository 'LICENSE'
            Destination = 'LICENSE.txt'
        },
        @{
            Source = Join-Path $repository 'THIRD_PARTY_NOTICES.md'
            Destination = 'THIRD_PARTY_NOTICES.txt'
        },
        @{
            Source = Join-Path $repository 'docs\operations\windows-portable-package.txt'
            Destination = 'INSTALL.txt'
        },
        @{
            Source = Join-Path $repository 'docs\operations\windows-installation-guide.md'
            Destination = 'INSTALLATION_GUIDE.md'
        },
        @{
            Source = Join-Path $repository 'docs\operations\windows-quick-start.md'
            Destination = 'QUICK_START.md'
        },
        @{
            Source = Join-Path $repository 'docs\operations\windows-troubleshooting.md'
            Destination = 'TROUBLESHOOTING.md'
        },
        @{
            Source = Join-Path $repository 'scripts\install-fusion-windows.ps1'
            Destination = 'INSTALL-FUSION-WINDOWS.ps1'
        },
        @{
            Source = Join-Path $repository 'docs\operations\fusion-windows-v0.1.0-release-notes.md'
            Destination = 'RELEASE_NOTES.txt'
        },
        @{
            Source = Join-Path $repository 'scripts\collect-fusion-windows-diagnostics.ps1'
            Destination = 'COLLECT_DIAGNOSTICS.ps1'
        }
    )
    foreach ($item in $contents) {
        if (-not (Test-Path -LiteralPath $item.Source -PathType Leaf)) {
            throw "Required portable-package file is missing: $($item.Source)"
        }
        Copy-Item -LiteralPath $item.Source -Destination (Join-Path $package $item.Destination)
    }

    $revision = (& git -C $repository rev-parse HEAD 2>$null).Trim()
    if ($LASTEXITCODE -ne 0 -or $revision -notmatch '^[0-9a-f]{40}$') {
        throw 'Could not identify the exact Git commit used for this package.'
    }
    $projectMetadata = Get-Content -LiteralPath (Join-Path $project 'pyproject.toml') -Raw
    $versionMatch = [regex]::Match($projectMetadata, '(?m)^version\s*=\s*"([^"]+)"')
    if (-not $versionMatch.Success -or $versionMatch.Groups[1].Value -notmatch '^[0-9A-Za-z.+!-]+$') {
        throw 'Could not identify a safe Fusion package version from pyproject.toml.'
    }
    $packageVersion = $versionMatch.Groups[1].Value
    $tags = @(& git -C $repository tag --points-at HEAD 2>$null)
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not read tags for the package source commit.'
    }
    $matchingTag = $tags |
        Where-Object { $_.Trim() -in @($packageVersion, "v$packageVersion") } |
        Select-Object -First 1
    if ($tags.Count -gt 0 -and -not $matchingTag) {
        throw "Source commit tag does not match Fusion package version $packageVersion."
    }
    $tag = if ($matchingTag) { $matchingTag.Trim() } else { '' }
    @(
        "package_version=$packageVersion"
        "source_commit=$revision"
        "source_tag=$($tag.Trim())"
    ) | Set-Content -LiteralPath (Join-Path $package 'BUILD-INFO.txt') -Encoding ascii

    $packageRoot = (Resolve-Path -LiteralPath $package).Path
    $packageManifest = Join-Path $packageRoot 'PACKAGE-SHA256SUMS.txt'
    $packageManifestLines = Get-ChildItem -LiteralPath $packageRoot -File -Recurse -Force |
        Where-Object { $_.FullName -ne $packageManifest } |
        Sort-Object FullName |
        ForEach-Object {
            $relative = [IO.Path]::GetRelativePath($packageRoot, $_.FullName).Replace('\', '/')
            $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            "$hash  $relative"
        }
    $packageManifestLines | Set-Content -LiteralPath $packageManifest -Encoding ascii

    $checksumLines = Get-ChildItem -LiteralPath $packageRoot -File -Recurse -Force |
        Sort-Object FullName |
        ForEach-Object {
            $relative = [IO.Path]::GetRelativePath($packageRoot, $_.FullName).Replace('\', '/')
            $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            "$hash  $relative"
        }
    $checksumLines | Set-Content -LiteralPath (Join-Path $output 'SHA256SUMS.txt') -Encoding ascii

    Write-Output $package
} finally {
    Pop-Location
}
