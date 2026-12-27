[CmdletBinding()]
param(
    [string]$PackageDirectory = (Join-Path $PSScriptRoot '..\generated-artifacts\fusion-windows\DecepticonFusion'),
    [string]$OutputDirectory = (Join-Path $PSScriptRoot '..\generated-artifacts\fusion-windows'),
    [string]$MakensisPath = ''
)

$ErrorActionPreference = 'Stop'
$repository = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$package = if ([IO.Path]::IsPathRooted($PackageDirectory)) {
    [IO.Path]::GetFullPath($PackageDirectory)
} else {
    [IO.Path]::GetFullPath((Join-Path $repository $PackageDirectory))
}
$output = if ([IO.Path]::IsPathRooted($OutputDirectory)) {
    [IO.Path]::GetFullPath($OutputDirectory)
} else {
    [IO.Path]::GetFullPath((Join-Path $repository $OutputDirectory))
}

if ($env:OS -ne 'Windows_NT') {
    throw 'A native Windows x64 machine is required to build the graphical installer.'
}
if (-not (Test-Path -LiteralPath (Join-Path $package 'DecepticonFusion.exe') -PathType Leaf)) {
    throw "The packaged executable is missing from $package."
}
if (-not (Test-Path -LiteralPath (Join-Path $package 'LICENSE.txt') -PathType Leaf)) {
    throw 'The installer requires the bundled LICENSE.txt file.'
}
if (-not (Test-Path -LiteralPath (Join-Path $package 'BUILD-INFO.txt') -PathType Leaf)) {
    throw 'The installer requires BUILD-INFO.txt from the verified package build.'
}

if ($MakensisPath) {
    $compiler = (Resolve-Path -LiteralPath $MakensisPath).Path
} else {
    $command = Get-Command makensis.exe -ErrorAction SilentlyContinue
    if (-not $command) {
        throw 'NSIS 3.13 is required. Install the verified compiler or provide -MakensisPath.'
    }
    $compiler = $command.Source
}

$versionInfo = (Get-Item -LiteralPath $compiler).VersionInfo
$compilerVersion = @($versionInfo.FileVersion, $versionInfo.ProductVersion) |
    Where-Object { $_ -match '\d+\.\d+' } |
    Select-Object -First 1
if (-not $compilerVersion) {
    # Some NSIS builds omit PE version resources; the no-argument banner is
    # supported and avoids relying on the undocumented /VERSION switch.
    $versionOutput = (& $compiler 2>&1 | Out-String)
    $versionMatch = [regex]::Match(
        $versionOutput,
        'MakeNSIS\s+v(?<version>\d+\.\d+(?:\.\d+)?)',
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    )
    if ($versionMatch.Success) {
        $compilerVersion = $versionMatch.Groups['version'].Value
    }
}
if ($compilerVersion -notmatch '^3\.13(?:\.|$)') {
    throw "Expected NSIS 3.13; found '$compilerVersion'."
}

$buildInfo = Get-Content -LiteralPath (Join-Path $package 'BUILD-INFO.txt')
$versionLine = $buildInfo | Where-Object { $_ -match '^package_version=' } | Select-Object -First 1
$commitLine = $buildInfo | Where-Object { $_ -match '^source_commit=' } | Select-Object -First 1
if ($versionLine -notmatch '^package_version=([0-9A-Za-z.+!-]+)$') {
    throw 'The package version is missing or unsafe.'
}
$version = $Matches[1]
if ($commitLine -notmatch '^source_commit=([0-9a-f]{40})$') {
    throw 'The package source commit is missing or invalid.'
}
$sourceCommit = $commitLine.Substring('source_commit='.Length)

$null = New-Item -ItemType Directory -Path $output -Force
$scriptPath = Join-Path $repository 'installer\decepticon-fusion.nsi'
if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
    throw "NSIS installer source is missing: $scriptPath"
}

$packageForNsis = $package.Replace('\', '/')
$outputForNsis = $output.Replace('\', '/')
& $compiler `
    "/DPACKAGE_DIR=$packageForNsis" `
    "/DOUTPUT_DIR=$outputForNsis" `
    "/DAPP_VERSION=$version" `
    $scriptPath
if ($LASTEXITCODE -ne 0) {
    throw "NSIS compilation failed with exit code $LASTEXITCODE."
}

$installer = Join-Path $output "DecepticonFusion-$version-windows-x64-setup.exe"
if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) {
    throw "NSIS did not create the expected installer: $installer"
}
$installerHash = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant()
"$installerHash  $([IO.Path]::GetFileName($installer))" |
    Set-Content -LiteralPath "$installer.sha256" -Encoding ascii
@(
    'installer_tool=NSIS 3.13'
    "package_version=$version"
    "source_commit=$sourceCommit"
    "installer_sha256=$installerHash"
) | Set-Content -LiteralPath (Join-Path $output 'INSTALLER-BUILD-INFO.txt') -Encoding ascii

Write-Output "Graphical installer: $installer"
Write-Output "SHA-256: $installerHash"
