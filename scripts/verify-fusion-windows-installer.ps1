[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$InstallerPath,
    [Parameter(Mandatory)][string]$PackageDirectory,
    [string]$TestRoot = (Join-Path $env:RUNNER_TEMP 'fusion-installer-smoke')
)

$ErrorActionPreference = 'Stop'
$installer = (Resolve-Path -LiteralPath $InstallerPath).Path
$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$sidecarPath = "$installer.sha256"
if (-not (Test-Path -LiteralPath $sidecarPath -PathType Leaf)) {
    throw "Installer checksum sidecar is missing: $sidecarPath"
}
$sidecar = Get-Content -LiteralPath $sidecarPath -Raw
if ($sidecar -notmatch '^([a-fA-F0-9]{64})  ([^\r\n]+)\s*$') {
    throw 'The installer checksum sidecar has an invalid format.'
}
$installerHash = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash
if ($installerHash -ine $Matches[1] -or [IO.Path]::GetFileName($installer) -cne $Matches[2]) {
    throw 'The graphical installer does not match its SHA-256 sidecar.'
}
$root = [IO.Path]::GetFullPath($TestRoot)
$null = New-Item -ItemType Directory -Path $root -Force

$appInstall = Join-Path $root 'graphical installer'
$appWorkspace = Join-Path $root 'graphical workspace'
$psInstall = Join-Path $root 'powershell installer'
$psWorkspace = Join-Path $root 'powershell workspace'
$appMarker = Join-Path $appWorkspace 'operator-data.txt'
$psMarker = Join-Path $psWorkspace 'operator-data.txt'
$userFile = Join-Path $psInstall 'operator-file.txt'
$softwareKeyPath = 'HKCU:\Software\DecepticonFusion'
$uninstallKeyPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\DecepticonFusion'
$oldSoftwareKey = if (Test-Path -LiteralPath $softwareKeyPath) {
    Get-ItemProperty -LiteralPath $softwareKeyPath
} else {
    $null
}

$startMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Decepticon Fusion'
$psInstallerScript = Join-Path $package 'INSTALL-FUSION-WINDOWS.ps1'
if (-not (Test-Path -LiteralPath $psInstallerScript -PathType Leaf)) {
    throw 'The Windows package does not contain INSTALL-FUSION-WINDOWS.ps1.'
}

try {
    $null = New-Item -ItemType Directory -Path $appWorkspace -Force
    Set-Content -LiteralPath $appMarker -Value 'preserve-me' -Encoding ascii
    $null = New-Item -Path $softwareKeyPath -Force
    Set-ItemProperty -LiteralPath $softwareKeyPath -Name Workspace -Value $appWorkspace

    $installResult = Start-Process -FilePath $installer `
        -ArgumentList @('/S', "/D=$appInstall") -Wait -PassThru
    if ($installResult.ExitCode -ne 0) {
        throw "Silent graphical install failed with exit code $($installResult.ExitCode)."
    }
    $installedExe = Join-Path $appInstall 'DecepticonFusion.exe'
    $uninstaller = Join-Path $appInstall 'Uninstall.exe'
    $appShortcut = Join-Path $startMenu 'Decepticon Fusion.lnk'
    foreach ($required in @($installedExe, $uninstaller, $appShortcut)) {
        if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
            throw "Graphical installer did not create $required."
        }
    }
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($appShortcut)
    if ($shortcut.TargetPath -ine $installedExe -or
        $shortcut.Arguments -notlike "*$appWorkspace*") {
        throw 'The Start menu shortcut does not preserve the selected workspace path.'
    }
    $savedWorkspace = (Get-ItemProperty -LiteralPath $softwareKeyPath).Workspace
    if ($savedWorkspace -ine $appWorkspace) {
        throw 'The graphical installer changed the selected workspace path.'
    }
    Write-Output 'Graphical installer: per-user install, shortcut, and custom workspace passed.'

    $uninstallResult = Start-Process -FilePath $uninstaller -ArgumentList '/S' -Wait -PassThru
    if ($uninstallResult.ExitCode -ne 0) {
        throw "Silent graphical uninstall failed with exit code $($uninstallResult.ExitCode)."
    }
    if (Test-Path -LiteralPath $appInstall) {
        throw 'The graphical uninstaller left its dedicated application folder behind.'
    }
    if (-not (Test-Path -LiteralPath $appMarker -PathType Leaf)) {
        throw 'The graphical uninstaller removed workspace data.'
    }
    if (Test-Path -LiteralPath $appShortcut) {
        throw 'The graphical uninstaller left its Start menu shortcut behind.'
    }
    Write-Output 'Graphical uninstall: application files removed and workspace preserved.'

    & $psInstallerScript -Action install -PackageDirectory $package `
        -InstallDirectory $psInstall -WorkspaceDirectory $psWorkspace `
        -NoPrompt -AcceptLicense
    if (-not (Test-Path -LiteralPath (Join-Path $psInstall 'DecepticonFusion.exe') -PathType Leaf)) {
        throw 'The PowerShell installer did not copy DecepticonFusion.exe.'
    }
    $null = New-Item -ItemType Directory -Path $psWorkspace -Force
    Set-Content -LiteralPath $psMarker -Value 'preserve-me' -Encoding ascii
    Set-Content -LiteralPath $userFile -Value 'keep-this-unmanaged-file' -Encoding ascii

    & $psInstallerScript -Action repair -PackageDirectory $package `
        -InstallDirectory $psInstall -WorkspaceDirectory $psWorkspace `
        -NoPrompt -AcceptLicense
    if (-not (Test-Path -LiteralPath $userFile -PathType Leaf)) {
        throw 'PowerShell repair removed a file that the installer did not create.'
    }

    & $psInstallerScript -Action uninstall -InstallDirectory $psInstall -NoPrompt
    if (-not (Test-Path -LiteralPath $psMarker -PathType Leaf)) {
        throw 'PowerShell uninstall removed workspace data.'
    }
    if (-not (Test-Path -LiteralPath $userFile -PathType Leaf)) {
        throw 'PowerShell uninstall removed an untracked user file.'
    }
    Write-Output 'PowerShell install, repair, and uninstall passed; workspace and unmanaged files were preserved.'
} finally {
    Remove-Item -LiteralPath $startMenu -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\DecepticonFusion' `
        -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\DecepticonFusion-PowerShell' `
        -Recurse -Force -ErrorAction SilentlyContinue
    if ($oldSoftwareKey) {
        $null = New-Item -Path $softwareKeyPath -Force
        foreach ($property in @('InstallDir', 'Workspace')) {
            if ($oldSoftwareKey.PSObject.Properties[$property]) {
                Set-ItemProperty -LiteralPath $softwareKeyPath -Name $property `
                    -Value $oldSoftwareKey.$property
            }
        }
    } else {
        Remove-Item -LiteralPath $softwareKeyPath -Recurse -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
