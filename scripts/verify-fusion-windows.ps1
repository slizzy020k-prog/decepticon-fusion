param(
    [int]$SourcePort = 18765
)

$PackagePort = 8765
$ErrorActionPreference = 'Stop'
$repository = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$project = Join-Path $repository 'packages\decepticon-fusion'
$runnerTemp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }
$testRoot = Join-Path $runnerTemp "decepticon-fusion-smoke-$([guid]::NewGuid().ToString('N'))"
$workspace = Join-Path $testRoot 'workspace'
$restoredWorkspace = Join-Path $testRoot 'restored'
$backup = Join-Path $testRoot 'Fusion-backup.zip'
$logDirectory = Join-Path $testRoot 'logs'
$packageOutput = Join-Path $runnerTemp 'fusion-windows-package'
$processIdLog = Join-Path $runnerTemp 'fusion-windows-process-ids.txt'
$package = Join-Path $packageOutput 'DecepticonFusion'
$executable = Join-Path $package 'DecepticonFusion.exe'
$uv = Get-Command uv.exe -ErrorAction SilentlyContinue
$pwsh = Get-Command pwsh.exe -ErrorAction SilentlyContinue

if ($env:OS -ne 'Windows_NT') {
    throw 'The Fusion Windows smoke test must run on Windows.'
}
if (-not $uv) {
    throw 'Install uv before running scripts/verify-fusion-windows.ps1.'
}
if (-not $pwsh) {
    throw 'PowerShell 7 (pwsh.exe) is required to run the Fusion launcher.'
}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class FusionConsoleControl
{
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    public delegate bool HandlerRoutine(uint controlType);

    private static readonly HandlerRoutine IgnoreCurrentProcessCtrlC = IgnoreCtrlC;

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool SetConsoleCtrlHandler(HandlerRoutine handler, bool add);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GenerateConsoleCtrlEvent(uint controlEvent, uint processGroupId);

    private static bool IgnoreCtrlC(uint controlType)
    {
        return controlType == 0 || controlType == 1;
    }

    public static bool SetIgnoreCtrlC(bool ignore)
    {
        return SetConsoleCtrlHandler(IgnoreCurrentProcessCtrlC, ignore);
    }
}
'@

New-Item -ItemType Directory -Path $testRoot, $logDirectory -Force | Out-Null
Remove-Item -LiteralPath $processIdLog -Force -ErrorAction SilentlyContinue
$script:processIdLog = $processIdLog
$env:LOCALAPPDATA = Join-Path $testRoot 'local-app-data'
New-Item -ItemType Directory -Path $env:LOCALAPPDATA -Force | Out-Null

function Invoke-FusionCli {
    param(
        [Parameter(Mandatory)]
        [string[]]$Arguments,
        [switch]$CaptureOutput
    )

    if ($CaptureOutput) {
        $output = & $uv.Source run --locked --python 3.13.18 --project $project `
            decepticon-fusion @Arguments
        $exitCode = $LASTEXITCODE
        if ($exitCode -ne 0) {
            throw "Fusion CLI failed with exit code ${exitCode}: $($output -join [Environment]::NewLine)"
        }
        return $output -join [Environment]::NewLine
    }

    & $uv.Source run --locked --python 3.13.18 --project $project decepticon-fusion @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Fusion CLI failed with exit code $LASTEXITCODE."
    }
}

function Start-ProcessTree {
    param(
        [Parameter(Mandatory)]
        [string]$FilePath,
        [AllowEmptyCollection()]
        [string[]]$ArgumentList = @(),
        [Parameter(Mandatory)]
        [string]$StdOutPath,
        [Parameter(Mandatory)]
        [string]$StdErrPath
    )

    $process = Start-Process `
        -FilePath $FilePath `
        -ArgumentList $ArgumentList `
        -PassThru `
        -NoNewWindow `
        -RedirectStandardOutput $StdOutPath `
        -RedirectStandardError $StdErrPath `
        -WorkingDirectory $repository
    Add-Content -LiteralPath $script:processIdLog -Value $process.Id
    return $process
}

function Stop-FusionGracefully {
    param(
        [Parameter(Mandatory)]
        [System.Diagnostics.Process]$Process,
        [Parameter(Mandatory)]
        [int]$Port
    )

    if (-not $Process.HasExited) {
        if (-not [FusionConsoleControl]::SetIgnoreCtrlC($true)) {
            throw "Could not protect the smoke-test shell from Ctrl+C (Win32 error $([Runtime.InteropServices.Marshal]::GetLastWin32Error()))."
        }
        try {
            if (-not [FusionConsoleControl]::GenerateConsoleCtrlEvent(0, 0)) {
                throw "Could not send Ctrl+C to the Fusion process (Win32 error $([Runtime.InteropServices.Marshal]::GetLastWin32Error()))."
            }
            if (-not $Process.WaitForExit(20000)) {
                throw "Fusion did not stop within 20 seconds after Ctrl+C on port $Port."
            }
        } finally {
            [void][FusionConsoleControl]::SetIgnoreCtrlC($false)
        }
    }

    $exitCode = $Process.ExitCode
    if ($exitCode -notin @(0, 1)) {
        throw "Fusion exited with unexpected code $exitCode after the graceful stop request."
    }
    if ($exitCode -eq 1) {
        Write-Host 'The Windows launcher reported exit code 1 after Ctrl+C; verifying listener release.'
    }

    $deadline = (Get-Date).AddSeconds(10)
    do {
        $listeners = @(
            Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue
        )
        if ($listeners.Count -eq 0) {
            Write-Host "Fusion shut down and released port $Port (launcher exit code $exitCode)."
            return
        }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)

    throw "Fusion still has a listener on port $Port after Ctrl+C (launcher exit code $exitCode)."
}

function Assert-NoListener {
    param([Parameter(Mandatory)][int]$Port)

    $listeners = @(
        Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue
    )
    if ($listeners.Count -ne 0) {
        throw "Unexpected listener already uses port $Port."
    }
}

function Wait-ForDashboard {
    param(
        [Parameter(Mandatory)]
        [int]$Port,
        [Parameter(Mandatory)]
        [System.Diagnostics.Process]$Process,
        [Parameter(Mandatory)]
        [string]$StdOutPath,
        [Parameter(Mandatory)]
        [string]$StdErrPath
    )

    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline) {
        if ($Process.HasExited) {
            $stdout = if (Test-Path $StdOutPath) { Get-Content $StdOutPath -Raw } else { '' }
            $stderr = if (Test-Path $StdErrPath) { Get-Content $StdErrPath -Raw } else { '' }
            throw "Fusion exited before serving port $Port.`n$stdout`n$stderr"
        }

        try {
            $response = Invoke-WebRequest -Uri "http://127.0.0.1:$Port/" -TimeoutSec 2
            if (
                $response.StatusCode -eq 200 -and
                $response.Content.Contains('DECEPTICON FUSION')
            ) {
                return
            }
        } catch {
            # Keep polling until the server responds or the deadline expires.
        }
        Start-Sleep -Milliseconds 500
    }

    $stdout = if (Test-Path $StdOutPath) { Get-Content $StdOutPath -Raw } else { '' }
    $stderr = if (Test-Path $StdErrPath) { Get-Content $StdErrPath -Raw } else { '' }
    throw "Fusion did not serve the expected dashboard on port $Port within 60 seconds.`n$stdout`n$stderr"
}

function Assert-LoopbackListener {
    param([Parameter(Mandatory)][int]$Port)

    $addresses = @(
        Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue |
            Select-Object -ExpandProperty LocalAddress -Unique
    )
    if ($addresses.Count -ne 1 -or $addresses[0] -ne '127.0.0.1') {
        throw "Expected port $Port to listen only on 127.0.0.1; found: $($addresses -join ', ')"
    }
}

function Assert-DashboardLocalGuards {
    param([Parameter(Mandatory)][int]$Port)

    $dashboardUrl = "http://127.0.0.1:$Port/"
    $hostStatus = & curl.exe --silent --show-error --output NUL --write-out '%{http_code}' `
        --noproxy '*' --header 'Host: attacker.example' $dashboardUrl
    if ($LASTEXITCODE -ne 0 -or $hostStatus -ne '403') {
        throw "Dashboard host-rebinding probe expected HTTP 403 on port $Port; received $hostStatus."
    }

    $writeStatus = & curl.exe --silent --show-error --output NUL --write-out '%{http_code}' `
        --noproxy '*' --request POST `
        --header 'Origin: https://attacker.example' `
        --header 'Content-Type: application/json' `
        --data '{"name":"blocked-cross-origin-fixture","authorised_targets":["127.0.0.1"]}' `
        "http://127.0.0.1:$Port/api/engagements"
    if ($LASTEXITCODE -ne 0 -or $writeStatus -ne '403') {
        throw "Dashboard cross-origin write probe expected HTTP 403 on port $Port; received $writeStatus."
    }
    Write-Host "Dashboard Host-rebinding and cross-origin write probes returned HTTP 403 on port $Port."
}

function Test-BrowserWasOpened {
    param([Parameter(Mandatory)][datetime]$StartedAt)

    foreach ($name in @('msedge', 'chrome', 'firefox')) {
        foreach ($browser in @(Get-Process -Name $name -ErrorAction SilentlyContinue)) {
            try {
                if ($browser.StartTime -ge $StartedAt.AddSeconds(-2)) {
                    return $true
                }
            } catch {
                # A browser process can exit while its start time is inspected.
            }
        }
    }
    return $false
}

Write-Host 'Running the Windows setup script.'
& (Join-Path $PSScriptRoot 'setup-fusion-windows.ps1')
if ($LASTEXITCODE -ne 0) {
    throw "Windows setup failed with exit code $LASTEXITCODE."
}

Write-Host 'Creating an isolated workspace and checking status.'
$status = Invoke-FusionCli -Arguments @('--workspace', $workspace, 'status') -CaptureOutput |
    ConvertFrom-Json
if ($status.product -ne 'Decepticon Fusion') {
    throw "Unexpected Fusion status response: $($status | ConvertTo-Json -Depth 6)"
}

Write-Host "Starting the source launcher on 127.0.0.1:$SourcePort."
Assert-NoListener -Port $SourcePort
$launcher = Join-Path $repository 'scripts\fusion-launch.ps1'
$escapedLauncher = $launcher.Replace("'", "''")
$escapedWorkspace = $workspace.Replace("'", "''")
$launchCommand = "& '$escapedLauncher' -NoBrowser -Workspace '$escapedWorkspace' -Port $SourcePort"
$encodedLaunchCommand = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($launchCommand))
$sourceStdOut = Join-Path $logDirectory 'source-stdout.log'
$sourceStdErr = Join-Path $logDirectory 'source-stderr.log'
$sourceProcess = $null
try {
    $sourceProcess = Start-ProcessTree `
        -FilePath $pwsh.Source `
        -ArgumentList @('-NoProfile', '-EncodedCommand', $encodedLaunchCommand) `
        -StdOutPath $sourceStdOut `
        -StdErrPath $sourceStdErr
    Wait-ForDashboard -Port $SourcePort -Process $sourceProcess -StdOutPath $sourceStdOut -StdErrPath $sourceStdErr
    Assert-LoopbackListener -Port $SourcePort
    Assert-DashboardLocalGuards -Port $SourcePort

    $sourceOutput = Get-Content $sourceStdOut -Raw
    if ($sourceOutput -notmatch [regex]::Escape("http://127.0.0.1:$SourcePort")) {
        throw "The launcher did not print its local URL. Output: $sourceOutput"
    }
    Write-Host "Source dashboard passed on 127.0.0.1:$SourcePort; launcher printed its local URL."
} finally {
    if ($sourceProcess) {
        Stop-FusionGracefully -Process $sourceProcess -Port $SourcePort
    }
}

Write-Host 'Checking that the CLI refuses a non-loopback bind.'
$nonLoopbackOutput = @(
    & $uv.Source run --locked --python 3.13.18 --project $project decepticon-fusion `
        --workspace (Join-Path $testRoot 'non-loopback-workspace') `
        serve --host 0.0.0.0 --port ($SourcePort + 1) 2>&1
)
$nonLoopbackExitCode = $LASTEXITCODE
if (
    $nonLoopbackExitCode -eq 0 -or
    ($nonLoopbackOutput -join [Environment]::NewLine) -notmatch 'remote dashboard binding is disabled'
) {
    throw "The CLI did not refuse a non-loopback bind: $($nonLoopbackOutput -join [Environment]::NewLine)"
}

Write-Host 'Creating and restoring a workspace backup.'
Invoke-FusionCli -Arguments @('--workspace', $workspace, 'backup', '--output', $backup)
if (-not (Test-Path -LiteralPath $backup -PathType Leaf)) {
    throw "Fusion did not create the backup archive at $backup."
}
Invoke-FusionCli -Arguments @(
    'restore',
    '--archive', $backup,
    '--destination', $restoredWorkspace
)
$restoredStatus = Invoke-FusionCli `
    -Arguments @('--workspace', $restoredWorkspace, 'status') `
    -CaptureOutput |
    ConvertFrom-Json
if ($restoredStatus.product -ne 'Decepticon Fusion') {
    throw 'Fusion status failed in the restored workspace.'
}

Write-Host 'Building the one-folder Windows package.'
if (Test-Path -LiteralPath $packageOutput) {
    Remove-Item -LiteralPath $packageOutput -Recurse -Force
}
& (Join-Path $PSScriptRoot 'build-fusion-windows.ps1') -OutputDirectory $packageOutput
if ($LASTEXITCODE -ne 0) {
    throw "The Windows package build failed with exit code $LASTEXITCODE."
}
if (-not (Test-Path -LiteralPath $executable -PathType Leaf)) {
    throw "The package executable was not found at $executable."
}

Write-Host "Launching the one-folder executable on 127.0.0.1:$PackagePort."
Assert-NoListener -Port $PackagePort
$env:LOCALAPPDATA = Join-Path $testRoot 'packaged-local-app-data'
$packageStdOut = Join-Path $logDirectory 'package-stdout.log'
$packageStdErr = Join-Path $logDirectory 'package-stderr.log'
$packageStartedAt = Get-Date
$packageProcess = $null
try {
    $packageProcess = Start-ProcessTree `
        -FilePath $executable `
        -ArgumentList @() `
        -StdOutPath $packageStdOut `
        -StdErrPath $packageStdErr
    Wait-ForDashboard -Port $PackagePort -Process $packageProcess -StdOutPath $packageStdOut -StdErrPath $packageStdErr
    Assert-LoopbackListener -Port $PackagePort
    Assert-DashboardLocalGuards -Port $PackagePort
    $browserDeadline = (Get-Date).AddSeconds(15)
    $printedPackageUrl = $false
    $openedBrowser = $false
    do {
        $packageOutputText = if (Test-Path $packageStdOut) { Get-Content $packageStdOut -Raw } else { '' }
        $printedPackageUrl = $packageOutputText -match [regex]::Escape("http://127.0.0.1:$PackagePort")
        $openedBrowser = Test-BrowserWasOpened -StartedAt $packageStartedAt
        if (-not $printedPackageUrl -and -not $openedBrowser) {
            Start-Sleep -Milliseconds 500
        }
    } while (-not $printedPackageUrl -and -not $openedBrowser -and (Get-Date) -lt $browserDeadline)

    if (-not $printedPackageUrl -and -not $openedBrowser) {
        throw "The packaged app did not print its local URL or start a browser. Output: $packageOutputText"
    }

    $packagedWorkspace = Join-Path $env:LOCALAPPDATA 'DecepticonFusion'
    if (-not (Test-Path -LiteralPath (Join-Path $packagedWorkspace 'databases\control_plane.db'))) {
        throw "The packaged app did not initialize its local workspace at $packagedWorkspace."
    }
    Write-Host "Packaged executable served the dashboard on 127.0.0.1:$PackagePort."
    if ($printedPackageUrl) {
        Write-Host 'The packaged executable printed its local URL.'
    } else {
        Write-Host 'The packaged executable opened a browser process.'
    }
} finally {
    if ($packageProcess) {
        Stop-FusionGracefully -Process $packageProcess -Port $PackagePort
    }
}

Write-Host "Backup and restore passed. The package is available at $package."
Write-Host 'All Fusion Windows smoke checks passed.'
