[CmdletBinding()]
param(
    [ValidateSet('install', 'repair', 'uninstall')]
    [string]$Action = 'install',
    [string]$PackageDirectory = $PSScriptRoot,
    [string]$InstallDirectory = (Join-Path $env:LOCALAPPDATA 'Programs\Decepticon Fusion'),
    [string]$WorkspaceDirectory = (Join-Path $env:LOCALAPPDATA 'DecepticonFusion'),
    [switch]$CreateDesktopShortcut,
    [switch]$Launch,
    [switch]$NoPrompt,
    [switch]$AcceptLicense
)

$ErrorActionPreference = 'Stop'
$script:installManifestName = 'FUSION-INSTALL-MANIFEST.json'
$script:packageManifestName = 'PACKAGE-SHA256SUMS.txt'
$script:uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\DecepticonFusion-PowerShell'

function Get-NormalizedPath {
    param([Parameter(Mandatory)][string]$Path)
    return [IO.Path]::GetFullPath($Path).TrimEnd(
        [IO.Path]::DirectorySeparatorChar,
        [IO.Path]::AltDirectorySeparatorChar
    )
}

function Test-SameOrChildPath {
    param(
        [Parameter(Mandatory)][string]$Parent,
        [Parameter(Mandatory)][string]$Child
    )
    $parentPath = Get-NormalizedPath $Parent
    $childPath = Get-NormalizedPath $Child
    if ($parentPath.Equals($childPath, [StringComparison]::OrdinalIgnoreCase)) {
        return $true
    }
    $prefix = $parentPath + [IO.Path]::DirectorySeparatorChar
    return $childPath.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
}

function Get-CompatibilitySummary {
    try {
        $os = Get-CimInstance Win32_OperatingSystem
        $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
        $gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object { $_.Name })
        $ramGb = [math]::Round([double]$os.TotalVisibleMemorySize / 1MB, 2)
        $isWindows11 = $os.Caption -match 'Windows 11' -and [int]$os.BuildNumber -ge 22000
        $hardwareMatch = $ramGb -ge 15.5 -and ($gpus -join ' ') -match 'RTX 3050'
        $nvidiaSmi = Get-Command nvidia-smi.exe -ErrorAction SilentlyContinue
        $nvidiaDetails = 'NVIDIA VRAM telemetry: not available'
        if ($nvidiaSmi) {
            $telemetry = @(
                & $nvidiaSmi.Source --query-gpu=name,memory.total --format=csv,noheader,nounits 2>$null
            )
            if ($LASTEXITCODE -eq 0 -and $telemetry.Count -gt 0) {
                $nvidiaDetails = "NVIDIA GPU/VRAM: $($telemetry -join '; ') MiB"
            }
        }
        return @(
            "Windows: $($os.Caption), build $($os.BuildNumber) ($(if ($isWindows11) { 'Windows 11 target' } else { 'Windows 11 not detected' }))"
            "CPU: $($cpu.Name), $($cpu.NumberOfCores) cores / $($cpu.NumberOfLogicalProcessors) logical processors"
            "Installed RAM: $ramGb GiB"
            "Display adapters: $(if ($gpus.Count) { $gpus -join ', ' } else { 'not detected' })"
            $nvidiaDetails
            "RTX 3050 / 16 GiB target: $(if ($hardwareMatch) { 'detected' } else { 'not detected' }); installation can continue"
        ) -join [Environment]::NewLine
    } catch {
        return "Compatibility inventory unavailable: $($_.Exception.Message)`r`nInstallation can continue; use COLLECT_DIAGNOSTICS.ps1 after first launch."
    }
}

function Read-PackageManifest {
    param([Parameter(Mandatory)][string]$Root)

    $rootPath = Get-NormalizedPath $Root
    $manifestCandidates = @(
        (Join-Path $rootPath $script:packageManifestName),
        (Join-Path (Split-Path -Parent $rootPath) 'SHA256SUMS.txt')
    )
    $manifestPath = $manifestCandidates |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
        Select-Object -First 1
    if (-not $manifestPath) {
        throw 'SHA256SUMS.txt is missing. Extract the complete verified Windows package before installing.'
    }

    $records = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($line in Get-Content -LiteralPath $manifestPath) {
        if ($line -notmatch '^([a-fA-F0-9]{64})  (.+)$') {
            throw "Invalid checksum entry in $manifestPath."
        }
        $expectedHash = $Matches[1]
        $relativePath = $Matches[2].Replace('/', [IO.Path]::DirectorySeparatorChar)
        if ([IO.Path]::IsPathRooted($relativePath) -or
            @($relativePath -split '[\\/]' | Where-Object { $_ -eq '..' }).Count -gt 0) {
            throw "Checksum path is not a safe relative path: $relativePath"
        }
        if (-not $seen.Add($relativePath)) {
            throw "Duplicate checksum entry: $relativePath"
        }
        $filePath = [IO.Path]::GetFullPath((Join-Path $rootPath $relativePath))
        if (-not (Test-SameOrChildPath -Parent $rootPath -Child $filePath) -or
            $filePath.Equals($rootPath, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Checksum path escapes the package folder: $relativePath"
        }
        if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
            throw "The package is missing $relativePath."
        }
        $attributes = [IO.File]::GetAttributes($filePath)
        if (($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "The package contains an unexpected link: $relativePath"
        }
        $actualHash = (Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash
        if ($actualHash -ine $expectedHash) {
            throw "Checksum mismatch for $relativePath."
        }
        $records.Add([pscustomobject]@{
            Path = $relativePath
            Hash = $actualHash.ToLowerInvariant()
            Source = $filePath
        }) | Out-Null
    }
    if ($records.Count -eq 0) {
        throw "The package checksum file is empty: $manifestPath"
    }
    return [pscustomobject]@{ ManifestPath = $manifestPath; Records = @($records) }
}

function Read-InstalledManifest {
    param([Parameter(Mandatory)][string]$Root)
    $path = Join-Path $Root $script:installManifestName
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        return $null
    }
    $manifest = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    if (-not $manifest.files -or -not $manifest.installDirectory) {
        throw "The install manifest is invalid: $path"
    }
    if (-not (Get-NormalizedPath $manifest.installDirectory).Equals(
        (Get-NormalizedPath $Root),
        [StringComparison]::OrdinalIgnoreCase
    )) {
        throw 'The install manifest does not match the selected application directory.'
    }
    return $manifest
}

function Remove-InstalledApplication {
    param([Parameter(Mandatory)][string]$Root)

    $rootPath = Get-NormalizedPath $Root
    if (-not (Test-Path -LiteralPath $rootPath -PathType Container)) {
        throw "The application folder does not exist: $rootPath"
    }
    $manifest = Read-InstalledManifest -Root $rootPath
    if (-not $manifest) {
        throw 'No Fusion install manifest exists here; refusing to remove an untracked folder.'
    }
    foreach ($relativePath in $manifest.files) {
        if ([IO.Path]::IsPathRooted([string]$relativePath) -or
            @(([string]$relativePath) -split '[\\/]' | Where-Object { $_ -eq '..' }).Count -gt 0) {
            throw "The install manifest contains an unsafe path: $relativePath"
        }
        $filePath = [IO.Path]::GetFullPath((Join-Path $rootPath ([string]$relativePath)))
        if (-not (Test-SameOrChildPath -Parent $rootPath -Child $filePath) -or
            $filePath.Equals($rootPath, [StringComparison]::OrdinalIgnoreCase)) {
            throw "The install manifest path escapes the app folder: $relativePath"
        }
        if (Test-Path -LiteralPath $filePath -PathType Leaf) {
            Remove-Item -LiteralPath $filePath -Force
        }
    }
    Remove-Item -LiteralPath (Join-Path $rootPath $script:installManifestName) -Force -ErrorAction SilentlyContinue
    Get-ChildItem -LiteralPath $rootPath -Directory -Recurse -Force -ErrorAction SilentlyContinue |
        Sort-Object { $_.FullName.Length } -Descending |
        ForEach-Object {
            if (-not (Get-ChildItem -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue)) {
                Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
            }
        }
    if (-not (Get-ChildItem -LiteralPath $rootPath -Force -ErrorAction SilentlyContinue)) {
        Remove-Item -LiteralPath $rootPath -Force
    }

    $startMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Decepticon Fusion'
    Remove-Item -LiteralPath (Join-Path $startMenu 'Decepticon Fusion.lnk') -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $startMenu -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Decepticon Fusion.lnk') `
        -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $script:uninstallKey -Recurse -Force -ErrorAction SilentlyContinue
    Write-Output "Removed Fusion application files from $rootPath. The separate workspace was not removed."
}

function New-FusionShortcut {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Executable,
        [Parameter(Mandatory)][string]$Workspace,
        [Parameter(Mandatory)][string]$WorkingDirectory
    )
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($Path)
    $shortcut.TargetPath = $Executable
    $shortcut.Arguments = '--workspace "' + $Workspace + '"'
    $shortcut.WorkingDirectory = $WorkingDirectory
    $shortcut.IconLocation = $Executable
    $shortcut.Save()
}

if ($env:OS -ne 'Windows_NT') {
    throw 'This installer runs on Windows.'
}

$installRoot = Get-NormalizedPath $InstallDirectory
if ($Action -eq 'uninstall') {
    if (Get-Process -Name DecepticonFusion -ErrorAction SilentlyContinue) {
        throw 'Close Decepticon Fusion before uninstalling it.'
    }
    Remove-InstalledApplication -Root $installRoot
    exit 0
}

$packageRoot = Get-NormalizedPath $PackageDirectory
$workspaceRoot = Get-NormalizedPath $WorkspaceDirectory
if ((Test-SameOrChildPath -Parent $installRoot -Child $workspaceRoot) -or
    (Test-SameOrChildPath -Parent $workspaceRoot -Child $installRoot)) {
    throw 'Choose separate application and workspace folders. Uninstall removes application files but preserves workspace data.'
}
if ($packageRoot -ne $installRoot -and (
    (Test-SameOrChildPath -Parent $packageRoot -Child $installRoot) -or
    (Test-SameOrChildPath -Parent $installRoot -Child $packageRoot)
)) {
    throw 'The portable source package and installation folder must be separate.'
}

$compatibility = Get-CompatibilitySummary
Write-Host 'System compatibility'
Write-Host $compatibility
Write-Host 'No model weights or providers will be downloaded or changed.'

if (-not $NoPrompt) {
    $response = Read-Host 'Type I ACCEPT to accept the bundled LICENSE.txt and continue'
    if ($response -cne 'I ACCEPT') {
        throw 'License was not accepted; installation was cancelled.'
    }
} elseif (-not $AcceptLicense) {
    throw 'Non-interactive installation requires -AcceptLicense.'
}

$package = Read-PackageManifest -Root $packageRoot
$existingInstall = Read-InstalledManifest -Root $installRoot
if ($Action -eq 'repair' -and -not $existingInstall) {
    throw 'Repair requires an existing Fusion install manifest in the selected application folder.'
}
if ($Action -eq 'repair' -and (Get-Process -Name DecepticonFusion -ErrorAction SilentlyContinue)) {
    throw 'Close Decepticon Fusion before repairing it.'
}
if ($Action -eq 'install' -and (Test-Path -LiteralPath $installRoot) -and -not $existingInstall) {
    throw "The target folder already exists and is not a managed Fusion installation: $installRoot"
}

$null = New-Item -ItemType Directory -Path $installRoot -Force
$null = New-Item -ItemType Directory -Path $workspaceRoot -Force
$managedFiles = [System.Collections.Generic.List[string]]::new()
foreach ($record in $package.Records) {
    $destination = [IO.Path]::GetFullPath((Join-Path $installRoot $record.Path))
    if (-not (Test-SameOrChildPath -Parent $installRoot -Child $destination) -or
        $destination.Equals($installRoot, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Package file path escapes the application folder: $($record.Path)"
    }
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $destination) -Force
    if (-not $record.Source.Equals($destination, [StringComparison]::OrdinalIgnoreCase)) {
        Copy-Item -LiteralPath $record.Source -Destination $destination -Force
    }
    $copyHash = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash
    if ($copyHash -ine $record.Hash) {
        throw "Copied file failed SHA-256 verification: $($record.Path)"
    }
    $managedFiles.Add($record.Path) | Out-Null
}

$packageManifestTarget = Join-Path $installRoot $script:packageManifestName
if (-not $package.ManifestPath.Equals($packageManifestTarget, [StringComparison]::OrdinalIgnoreCase)) {
    Copy-Item -LiteralPath $package.ManifestPath -Destination $packageManifestTarget -Force
}
$managedFiles.Add($script:packageManifestName) | Out-Null

if ($existingInstall) {
    $currentPaths = [System.Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase
    )
    foreach ($path in $managedFiles) { $null = $currentPaths.Add($path) }
    foreach ($oldPath in $existingInstall.files) {
        if ($currentPaths.Contains([string]$oldPath)) { continue }
        $oldFile = [IO.Path]::GetFullPath((Join-Path $installRoot ([string]$oldPath)))
        if ((Test-SameOrChildPath -Parent $installRoot -Child $oldFile) -and
            (Test-Path -LiteralPath $oldFile -PathType Leaf)) {
            Remove-Item -LiteralPath $oldFile -Force
        }
    }
}

$buildInfoPath = Join-Path $installRoot 'BUILD-INFO.txt'
$version = 'unknown'
if (Test-Path -LiteralPath $buildInfoPath -PathType Leaf) {
    $versionLine = Get-Content -LiteralPath $buildInfoPath |
        Where-Object { $_ -match '^package_version=' } |
        Select-Object -First 1
    if ($versionLine -match '^package_version=([0-9A-Za-z.+!-]+)$') {
        $version = $Matches[1]
    }
}
$installManifest = [pscustomobject]@{
    installDirectory = $installRoot
    workspaceDirectory = $workspaceRoot
    appVersion = $version
    files = @($managedFiles)
}
$installManifest |
    ConvertTo-Json -Depth 5 |
    Set-Content -LiteralPath (Join-Path $installRoot $script:installManifestName) -Encoding utf8

$startMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Decepticon Fusion'
$null = New-Item -ItemType Directory -Path $startMenu -Force
$executable = Join-Path $installRoot 'DecepticonFusion.exe'
if (-not (Test-Path -LiteralPath $executable -PathType Leaf)) {
    throw 'The packaged DecepticonFusion.exe was not installed.'
}
New-FusionShortcut `
    -Path (Join-Path $startMenu 'Decepticon Fusion.lnk') `
    -Executable $executable `
    -Workspace $workspaceRoot `
    -WorkingDirectory $installRoot
if ($CreateDesktopShortcut) {
    New-FusionShortcut `
        -Path (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Decepticon Fusion.lnk') `
        -Executable $executable `
        -Workspace $workspaceRoot `
        -WorkingDirectory $installRoot
}

$uninstallScript = Join-Path $installRoot 'INSTALL-FUSION-WINDOWS.ps1'
$uninstallCommand = 'powershell.exe -NoProfile -File "' + $uninstallScript +
    '" -Action uninstall -NoPrompt -InstallDirectory "' + $installRoot + '"'
$null = New-Item -Path $script:uninstallKey -Force
Set-ItemProperty -LiteralPath $script:uninstallKey -Name DisplayName -Value 'Decepticon Fusion'
Set-ItemProperty -LiteralPath $script:uninstallKey -Name DisplayVersion -Value $version
Set-ItemProperty -LiteralPath $script:uninstallKey -Name InstallLocation -Value $installRoot
Set-ItemProperty -LiteralPath $script:uninstallKey -Name UninstallString -Value $uninstallCommand
New-ItemProperty -Path $script:uninstallKey -Name NoModify -Value 1 -PropertyType DWord -Force |
    Out-Null
New-ItemProperty -Path $script:uninstallKey -Name NoRepair -Value 1 -PropertyType DWord -Force |
    Out-Null

Write-Output "Fusion $version installed at $installRoot"
Write-Output "Workspace: $workspaceRoot"
Write-Output 'Repair copies verified application files and preserves the workspace.'
Write-Output 'Uninstall removes only tracked application files and shortcuts; it preserves the workspace.'
if ($Launch) {
    Start-Process -FilePath $executable -ArgumentList @('--workspace', "`"$workspaceRoot`"") `
        -WorkingDirectory $installRoot
}
