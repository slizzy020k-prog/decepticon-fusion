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
$packageArchive = Join-Path $testRoot 'DecepticonFusion-test.zip'
$extractedRoot = Join-Path $testRoot 'extracted-package'
$reportPath = Join-Path $testRoot 'windows-acceptance-report.md'
$uv = Get-Command uv.exe -ErrorAction SilentlyContinue
$pwsh = Get-Command pwsh.exe -ErrorAction SilentlyContinue
$script:acceptanceChecks = [System.Collections.Generic.List[object]]::new()

function Add-AcceptanceCheck {
    param(
        [Parameter(Mandatory)]
        [string]$Name,
        [Parameter(Mandatory)]
        [ValidateSet('PASS', 'INFO', 'NOT RUN', 'FAIL')]
        [string]$Status,
        [Parameter(Mandatory)]
        [string]$Details
    )

    $script:acceptanceChecks.Add([pscustomobject]@{
        Name = $Name
        Status = $Status
        Details = $Details
    }) | Out-Null
}

function Write-AcceptanceReport {
    $reportDirectory = Split-Path -Parent $reportPath
    New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
    $lines = @(
        '# Decepticon Fusion Windows Acceptance Report'
        ''
        "- Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss K')"
        "- Host: $env:COMPUTERNAME"
        "- Report: $reportPath"
        '- Model download or training: not performed'
        ''
        '| Check | Status | Evidence / notes |'
        '|---|---|---|'
    )
    foreach ($check in $script:acceptanceChecks) {
        $details = ($check.Details -replace '\|', '\|' -replace '\r?\n', ' ')
        $lines += "| $($check.Name) | $($check.Status) | $details |"
    }
    $lines += @(
        ''
        "Logs: $logDirectory"
        ''
        'This report records checks performed by the local Windows acceptance script.'
        'It does not claim Windows 11 or RTX 3050 qualification unless the recorded'
        'host and hardware actually match those targets.'
    )
    Set-Content -LiteralPath $reportPath -Value $lines -Encoding utf8
}

trap {
    $failureMessage = $_.Exception.Message
    try {
        Add-AcceptanceCheck -Name 'Script failure' -Status 'FAIL' -Details $failureMessage
        Write-AcceptanceReport
        Write-Host "Partial acceptance report: $reportPath"
    } catch {
        Write-Host "Could not write the partial Windows acceptance report: $($_.Exception.Message)"
    }
    throw
}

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
$script:engagementId = $null
$env:LOCALAPPDATA = Join-Path $testRoot 'local-app-data'
New-Item -ItemType Directory -Path $env:LOCALAPPDATA -Force | Out-Null

try {
    $osInfo = Get-CimInstance Win32_OperatingSystem
    $processorInfo = Get-CimInstance Win32_Processor | Select-Object -First 1
    $gpuNames = @(
        Get-CimInstance Win32_VideoController |
            Select-Object -ExpandProperty Name
    )
    Add-AcceptanceCheck `
        -Name 'Host and hardware inventory' `
        -Status 'INFO' `
        -Details "OS=$($osInfo.Caption) build=$($osInfo.BuildNumber); processor=$($processorInfo.Name); display adapters=$($gpuNames -join ', '); RAM and GPU qualification require matching measured hardware."
} catch {
    Add-AcceptanceCheck `
        -Name 'Host and hardware inventory' `
        -Status 'INFO' `
        -Details "Hardware inventory was unavailable: $($_.Exception.Message)"
}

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
Add-AcceptanceCheck -Name 'Windows setup' -Status 'PASS' -Details 'The Windows setup script completed successfully.'

Write-Host 'Creating an isolated workspace and checking status.'
$status = Invoke-FusionCli -Arguments @('--workspace', $workspace, 'status') -CaptureOutput |
    ConvertFrom-Json
if ($status.product -ne 'Decepticon Fusion') {
    throw "Unexpected Fusion status response: $($status | ConvertTo-Json -Depth 6)"
}
Add-AcceptanceCheck `
    -Name 'CLI and isolated workspace' `
    -Status 'PASS' `
    -Details "CLI status returned $($status.product) with privacy mode $($status.privacy_mode); workspace initialized at the temporary acceptance path."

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
    Add-AcceptanceCheck `
        -Name 'Source startup, dashboard, and loopback binding' `
        -Status 'PASS' `
        -Details "Dashboard returned HTTP 200 on 127.0.0.1:$SourcePort; listener and cross-origin/host-rebinding checks passed."

    $setupStatus = Invoke-RestMethod -Uri "http://127.0.0.1:$SourcePort/api/setup" -TimeoutSec 10
    $smokeResult = Invoke-RestMethod `
        -Uri "http://127.0.0.1:$SourcePort/api/setup/smoke" `
        -Method Post `
        -TimeoutSec 20
    if (-not $smokeResult.passed -or $smokeResult.external_requests -ne 0 -or $smokeResult.model_requests -ne 0) {
        throw "Local diagnostic smoke checks did not pass: $($smokeResult | ConvertTo-Json -Depth 6)"
    }
    $databaseSummary = @(
        $setupStatus.databases | ForEach-Object {
            "$($_.name):$($_.exists):$($_.bytes)"
        }
    ) -join ', '
    Add-AcceptanceCheck `
        -Name 'Local diagnostics and persistence' `
        -Status 'PASS' `
        -Details "Setup reported $($setupStatus.privacy_mode); SQLite diagnostics passed with zero external/model requests. Databases: $databaseSummary."

    $modelStatus = Invoke-RestMethod -Uri "http://127.0.0.1:$SourcePort/api/models" -TimeoutSec 10
    $providerCount = @($modelStatus.providers).Count
    $providerCheckStatus = if ($providerCount -eq 0) { 'PASS' } else { 'INFO' }
    Add-AcceptanceCheck `
        -Name 'Optional provider absence and no-model startup' `
        -Status $providerCheckStatus `
        -Details "The dashboard model endpoint remained available with $providerCount configured providers; no inference or model download was started."

    $createdEngagement = Invoke-RestMethod `
        -Uri "http://127.0.0.1:$SourcePort/api/engagements" `
        -Method Post `
        -ContentType 'application/json' `
        -Body (@{
            name = 'windows-acceptance-fixture'
            authorised_targets = @('example.test')
            active_capabilities_enabled = $false
        } | ConvertTo-Json -Depth 4) `
        -TimeoutSec 10
    $script:engagementId = $createdEngagement.engagement.engagement_id
    if (-not $script:engagementId) {
        throw 'The source dashboard did not return an engagement identifier for the persistence test.'
    }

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

Write-Host 'Restarting the source dashboard and checking persisted engagement state.'
Assert-NoListener -Port $SourcePort
$restartStdOut = Join-Path $logDirectory 'source-restart-stdout.log'
$restartStdErr = Join-Path $logDirectory 'source-restart-stderr.log'
$restartProcess = $null
try {
    $restartProcess = Start-ProcessTree `
        -FilePath $pwsh.Source `
        -ArgumentList @('-NoProfile', '-EncodedCommand', $encodedLaunchCommand) `
        -StdOutPath $restartStdOut `
        -StdErrPath $restartStdErr
    Wait-ForDashboard `
        -Port $SourcePort `
        -Process $restartProcess `
        -StdOutPath $restartStdOut `
        -StdErrPath $restartStdErr
    $persistedEngagements = @(
        Invoke-RestMethod -Uri "http://127.0.0.1:$SourcePort/api/engagements" -TimeoutSec 10
    )
    if (-not ($persistedEngagements | Where-Object { $_.engagement_id -eq $script:engagementId })) {
        throw "Engagement $($script:engagementId) was not present after restarting the dashboard."
    }
    Add-AcceptanceCheck `
        -Name 'SQLite-backed state after restart' `
        -Status 'PASS' `
        -Details "The local engagement $($script:engagementId) remained available after a clean dashboard restart."
} finally {
    if ($restartProcess) {
        Stop-FusionGracefully -Process $restartProcess -Port $SourcePort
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
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $package,
    $packageArchive,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $false
)
$packageArchiveHash = (Get-FileHash -LiteralPath $packageArchive -Algorithm SHA256).Hash
$builtExecutableHash = (Get-FileHash -LiteralPath $executable -Algorithm SHA256).Hash
Expand-Archive -LiteralPath $packageArchive -DestinationPath $extractedRoot -Force
$extractedExecutable = Join-Path $extractedRoot 'DecepticonFusion.exe'
if (-not (Test-Path -LiteralPath $extractedExecutable -PathType Leaf)) {
    throw 'The extracted package did not contain DecepticonFusion.exe.'
}
$extractedExecutableHash = (Get-FileHash -LiteralPath $extractedExecutable -Algorithm SHA256).Hash
if ($builtExecutableHash -ne $extractedExecutableHash) {
    throw "The packaged executable hash changed during archive extraction: $builtExecutableHash != $extractedExecutableHash."
}
$extractedFileCount = @(Get-ChildItem -LiteralPath $extractedRoot -File -Recurse).Count
Add-AcceptanceCheck `
    -Name 'Package archive extraction and SHA-256' `
    -Status 'PASS' `
    -Details "Archive SHA-256=$packageArchiveHash; executable SHA-256=$extractedExecutableHash; extracted files=$extractedFileCount."

Write-Host "Launching the one-folder executable on 127.0.0.1:$PackagePort."
Assert-NoListener -Port $PackagePort
$env:LOCALAPPDATA = Join-Path $testRoot 'packaged-local-app-data'
$packagedWorkspace = Join-Path $testRoot 'operator selected workspace'
$packageStdOut = Join-Path $logDirectory 'package-stdout.log'
$packageStdErr = Join-Path $logDirectory 'package-stderr.log'
$packageStartedAt = Get-Date
$packageProcess = $null
try {
    $packageProcess = Start-ProcessTree `
        -FilePath $extractedExecutable `
        -ArgumentList @('--workspace', "`"$packagedWorkspace`"") `
        -StdOutPath $packageStdOut `
        -StdErrPath $packageStdErr
    Wait-ForDashboard -Port $PackagePort -Process $packageProcess -StdOutPath $packageStdOut -StdErrPath $packageStdErr
    Assert-LoopbackListener -Port $PackagePort
    Assert-DashboardLocalGuards -Port $PackagePort
    $packageSetup = Invoke-RestMethod -Uri "http://127.0.0.1:$PackagePort/api/setup" -TimeoutSec 10
    $packageSmoke = Invoke-RestMethod `
        -Uri "http://127.0.0.1:$PackagePort/api/setup/smoke" `
        -Method Post `
        -TimeoutSec 20
    if (-not $packageSmoke.passed -or $packageSmoke.external_requests -ne 0 -or $packageSmoke.model_requests -ne 0) {
        throw "Packaged local diagnostics did not pass: $($packageSmoke | ConvertTo-Json -Depth 6)"
    }
    $packageModels = Invoke-RestMethod -Uri "http://127.0.0.1:$PackagePort/api/models" -TimeoutSec 10
    Add-AcceptanceCheck `
        -Name 'Extracted package dashboard and diagnostics' `
        -Status 'PASS' `
        -Details "The extracted executable served the dashboard in $($packageSetup.privacy_mode); local diagnostics passed with zero external/model requests and $(@($packageModels.providers).Count) configured providers."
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
    if (Test-Path -LiteralPath $extractedRoot) {
        Remove-Item -LiteralPath $extractedRoot -Recurse -Force
    }
    if (Test-Path -LiteralPath $extractedRoot) {
        Add-AcceptanceCheck `
            -Name 'Temporary extraction removal' `
            -Status 'FAIL' `
            -Details 'The temporary extracted test directory still exists.'
        throw 'The temporary extracted test directory could not be removed.'
    }
    Add-AcceptanceCheck `
        -Name 'Temporary extraction removal' `
        -Status 'PASS' `
        -Details 'The extracted smoke-test directory was removed; the built package output remains available for inspection.'
}

Add-AcceptanceCheck `
    -Name 'Local provider benchmark' `
    -Status 'NOT RUN' `
    -Details 'The Windows smoke test does not install or download a model; run the explicit dashboard benchmark only with an operator-installed local model.'
Write-AcceptanceReport
Write-Host "Backup and restore passed. The package is available at $package."
Write-Host "Readable acceptance report: $reportPath"
Write-Host 'All Fusion Windows smoke checks passed.'
