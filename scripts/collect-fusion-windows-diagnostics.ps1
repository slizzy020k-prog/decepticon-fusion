[CmdletBinding()]
param(
    [string]$ApplicationPath = (Join-Path $PSScriptRoot 'DecepticonFusion.exe'),
    [string]$OutputDirectory = (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'DecepticonFusionDiagnostics'),
    [switch]$RunLocalBenchmarks
)

$ErrorActionPreference = 'Stop'
$port = 8765
$baseUrl = "http://127.0.0.1:$port"
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$reportPath = Join-Path $OutputDirectory "fusion-diagnostics-$timestamp.md"
$stdoutPath = Join-Path $OutputDirectory "fusion-stdout-$timestamp.log"
$stderrPath = Join-Path $OutputDirectory "fusion-stderr-$timestamp.log"
$script:checks = [System.Collections.Generic.List[object]]::new()
$script:metrics = [System.Collections.Generic.List[object]]::new()
$script:fusionProcess = $null
$script:peakFusionRssMb = $null
$script:peakSystemRamUsedGb = $null
$script:peakSystemRamUsedPercent = $null
$script:peakVramUsedMb = $null
$script:startupAttempted = $false
$script:startupCheckAdded = $false

function Add-Check {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)]
        [ValidateSet('PASS', 'INFO', 'NOT RUN', 'FAIL', 'PENDING LOCAL VALIDATION')]
        [string]$Status,
        [Parameter(Mandatory)][string]$Details
    )
    $script:checks.Add([pscustomobject]@{ Name = $Name; Status = $Status; Details = $Details }) | Out-Null
}

function Add-Metric {
    param([Parameter(Mandatory)][string]$Name, [AllowNull()][object]$Value)
    $script:metrics.Add([pscustomobject]@{
        Name = $Name
        Value = if ($null -eq $Value -or "$Value" -eq '') { 'not measured' } else { "$Value" }
    }) | Out-Null
}

function Add-ResourceSample {
    try {
        $os = Get-CimInstance Win32_OperatingSystem
        $totalKb = [double]$os.TotalVisibleMemorySize
        $usedKb = $totalKb - [double]$os.FreePhysicalMemory
        if ($totalKb -gt 0) {
            $usedGb = [math]::Round($usedKb / 1MB, 2)
            $usedPercent = [math]::Round(100 * $usedKb / $totalKb, 1)
            if ($null -eq $script:peakSystemRamUsedGb -or $usedGb -gt $script:peakSystemRamUsedGb) {
                $script:peakSystemRamUsedGb = $usedGb
                $script:peakSystemRamUsedPercent = $usedPercent
            }
        }
    } catch {
        # Hardware inventory records whether the operating-system sample was unavailable.
    }

    if ($script:fusionProcess) {
        try {
            $process = Get-Process -Id $script:fusionProcess.Id -ErrorAction Stop
            $rssMb = [math]::Round($process.WorkingSet64 / 1MB, 1)
            if ($null -eq $script:peakFusionRssMb -or $rssMb -gt $script:peakFusionRssMb) {
                $script:peakFusionRssMb = $rssMb
            }
        } catch {
            # The process can exit between samples.
        }
    }

    $nvidiaSmi = Get-Command nvidia-smi.exe -ErrorAction SilentlyContinue
    if ($nvidiaSmi) {
        $rows = @(
            & $nvidiaSmi.Source `
                --query-gpu=name,memory.total,memory.used,memory.free,utilization.gpu,driver_version `
                --format=csv,noheader,nounits 2>$null
        )
        if ($LASTEXITCODE -eq 0) {
            $usedTotal = 0
            $foundGpu = $false
            foreach ($row in $rows) {
                $parts = @("$row" -split ',\s*')
                if ($parts.Count -ge 6 -and $parts[2] -match '^\d+(?:\.\d+)?$') {
                    $foundGpu = $true
                    $usedTotal += [double]$parts[2]
                }
            }
            if ($foundGpu -and ($null -eq $script:peakVramUsedMb -or $usedTotal -gt $script:peakVramUsedMb)) {
                $script:peakVramUsedMb = [math]::Round($usedTotal, 0)
            }
        }
    }
}

function Test-PackagedFileIntegrity {
    param([Parameter(Mandatory)][string]$ExecutablePath)

    $packageRoot = [IO.Path]::GetDirectoryName($ExecutablePath)
    $manifestPath = Join-Path $packageRoot 'PACKAGE-SHA256SUMS.txt'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        Add-Check -Name 'Packaged file integrity' -Status 'NOT RUN' `
            -Details 'No package hash manifest was found beside the application executable.'
        Add-Metric -Name 'Verified packaged files' -Value 'NOT MEASURED; manifest unavailable'
        return
    }

    $rootPrefix = $packageRoot.TrimEnd([IO.Path]::DirectorySeparatorChar) +
        [IO.Path]::DirectorySeparatorChar
    $verified = 0
    try {
        foreach ($line in Get-Content -LiteralPath $manifestPath) {
            $entry = [regex]::Match($line, '^([a-fA-F0-9]{64})  (.+)$')
            if (-not $entry.Success) {
                throw 'The package hash manifest contains an invalid entry.'
            }
            $relative = $entry.Groups[2].Value.Replace('/', [IO.Path]::DirectorySeparatorChar)
            $filePath = [IO.Path]::GetFullPath((Join-Path $packageRoot $relative))
            if (-not $filePath.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                throw 'A package hash entry resolves outside the application directory.'
            }
            if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
                throw "Packaged file is missing: $relative"
            }
            $actual = (Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash
            if ($actual -ine $entry.Groups[1].Value) {
                throw "Packaged file hash mismatch: $relative"
            }
            $verified++
        }
        if ($verified -eq 0) {
            throw 'The package hash manifest contains no files.'
        }
    } catch {
        Add-Check -Name 'Packaged file integrity' -Status 'FAIL' -Details $_.Exception.Message
        Add-Metric -Name 'Verified packaged files' -Value "failed after $verified files"
        throw
    }

    Add-Check -Name 'Packaged file integrity' -Status 'PASS' `
        -Details "Verified $verified packaged file hashes against the included manifest."
    Add-Metric -Name 'Verified packaged files' -Value $verified
}

function Invoke-TrackedApiRequest {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][string]$Method,
        [string]$BodyJson
    )

    Add-ResourceSample
    $job = Start-Job -ArgumentList $Uri, $Method, $BodyJson -ScriptBlock {
        param($RequestUri, $RequestMethod, $RequestBody)
        try {
            $request = @{ Uri = $RequestUri; Method = $RequestMethod; TimeoutSec = 900 }
            if ($RequestBody) {
                $request.Body = $RequestBody
                $request.ContentType = 'application/json'
            }
            $value = Invoke-RestMethod @request
            [pscustomobject]@{ ok = $true; value = $value } | ConvertTo-Json -Depth 40 -Compress
        } catch {
            [pscustomobject]@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress
        }
    }

    try {
        while ((Get-Job -Id $job.Id).State -eq 'Running') {
            Add-ResourceSample
            Start-Sleep -Seconds 1
        }
        $raw = Receive-Job -Id $job.Id -Wait
        $result = ($raw -join '') | ConvertFrom-Json
        if (-not $result.ok) {
            throw "Local diagnostic request failed: $($result.error)"
        }
        return $result.value
    } finally {
        Remove-Job -Id $job.Id -Force -ErrorAction SilentlyContinue
        Add-ResourceSample
    }
}

function Resolve-LocalAssignment {
    param([Parameter(Mandatory)]$Models, [Parameter(Mandatory)][string]$Role)
    $assignment = $Models.role_assignments.$Role
    if (-not $assignment -or "$assignment" -notmatch ':') {
        return $null
    }
    $parts = "$assignment" -split ':', 2
    $providerName = $parts[0]
    $modelId = $parts[1]
    $provider = $Models.providers | Where-Object { $_.name -eq $providerName -and $_.enabled } |
        Select-Object -First 1
    if (-not $provider -or -not $provider.is_local) {
        return $null
    }
    try {
        $uri = [Uri]$provider.base_url
        if (-not $uri.IsLoopback) {
            return $null
        }
    } catch {
        return $null
    }
    return [pscustomobject]@{ Provider = $providerName; Model = $modelId }
}

function Test-InstalledLoopbackModel {
    param([AllowNull()]$Assignment)

    if (-not $Assignment) {
        return $false
    }
    try {
        $provider = [Uri]::EscapeDataString($Assignment.Provider)
        $inventory = Invoke-RestMethod `
            -Uri "$baseUrl/api/models/providers/$provider/discover" `
            -Method Post `
            -TimeoutSec 60
        return @($inventory.models | Where-Object { $_.model_id -eq $Assignment.Model }).Count -gt 0
    } catch {
        # Do not include provider URLs, model names, or exception text in the report.
        return $false
    }
}

function Stop-FusionGracefully {
    if (-not $script:fusionProcess) {
        Add-Check -Name 'Application shutdown' -Status 'NOT RUN' -Details 'No diagnostic-owned application process was started.'
        return
    }
    if ($script:fusionProcess.HasExited) {
        Add-Check -Name 'Application shutdown' -Status 'FAIL' -Details 'The application exited before the diagnostic shutdown request.'
        return
    }
    if (-not [FusionDiagnosticsConsole]::SetIgnoreCtrlC($true)) {
        throw "Could not protect the diagnostic shell from Ctrl+C (Win32 error $([Runtime.InteropServices.Marshal]::GetLastWin32Error()))."
    }
    try {
        if (-not [FusionDiagnosticsConsole]::GenerateConsoleCtrlEvent(0, 0)) {
            throw "Could not send Ctrl+C to Fusion (Win32 error $([Runtime.InteropServices.Marshal]::GetLastWin32Error()))."
        }
        if (-not $script:fusionProcess.WaitForExit(20000)) {
            throw 'Fusion did not stop within 20 seconds after the graceful shutdown request.'
        }
    } finally {
        [void][FusionDiagnosticsConsole]::SetIgnoreCtrlC($false)
    }

    $deadline = (Get-Date).AddSeconds(10)
    do {
        $listeners = @(
            Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue
        )
        if ($listeners.Count -eq 0) {
            Add-Check -Name 'Application shutdown' -Status 'PASS' -Details 'Fusion stopped after Ctrl+C and released its loopback port.'
            return
        }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    throw "Fusion stopped but port $port remained in LISTEN state."
}

function Write-Report {
    $peakFusionText = if ($null -eq $script:peakFusionRssMb) {
        'not measured'
    } else {
        "$($script:peakFusionRssMb) MiB"
    }
    $peakRamText = if ($null -eq $script:peakSystemRamUsedGb) {
        'not measured'
    } else {
        "$($script:peakSystemRamUsedGb) GiB ($($script:peakSystemRamUsedPercent)%)"
    }
    $peakVramText = if ($null -eq $script:peakVramUsedMb) {
        'not measured'
    } else {
        "$($script:peakVramUsedMb) MiB across detected NVIDIA GPUs"
    }
    $peakSharedGpuText = 'NOT MEASURED; no reliable shared-memory counter is collected'
    $lines = @(
        '# Decepticon Fusion Windows Diagnostics'
        ''
        "- Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss K')"
        "- PowerShell: $($PSVersionTable.PSVersion)"
        '- Model weights downloaded or changed: no'
        '- User documents, prompts, credentials, provider URLs, and model outputs included: no'
        '- Physical hardware qualification: PENDING LOCAL VALIDATION'
        ''
        '## Hardware'
        ''
        '| Item | Measurement |'
        '|---|---|'
    )
    foreach ($item in $script:hardwareRows) {
        $lines += "| $($item.Name) | $($item.Value -replace '\|', '\|') |"
    }
    $lines += @(
        ''
        '## Peak resource measurements'
        ''
        '| Metric | Measurement |'
        '|---|---|'
        "| Peak Fusion process working set | $peakFusionText |"
        "| Peak system RAM used | $peakRamText |"
        "| Peak dedicated VRAM used | $peakVramText |"
        "| Peak shared GPU memory | $peakSharedGpuText |"
        ''
        '## Benchmark metrics'
        ''
        '| Metric | Measurement |'
        '|---|---|'
    )
    foreach ($metric in $script:metrics) {
        $lines += "| $($metric.Name) | $($metric.Value -replace '\|', '\|') |"
    }
    $lines += @(
        ''
        '## Checks'
        ''
        '| Check | Status | Evidence / notes |'
        '|---|---|---|'
    )
    foreach ($check in $script:checks) {
        $details = ($check.Details -replace '\|', '\|' -replace '\r?\n', ' ')
        $lines += "| $($check.Name) | $($check.Status) | $details |"
    }
    $lines += @(
        ''
        '## Error and dependency summary'
        ''
        "- Application log error indicators: $($script:logErrorSummary)"
        '- Detailed logs are not included to avoid collecting unrelated local data.'
        '- Review this report before sharing it. Hardware qualification remains pending until the local acceptance results are reviewed.'
        ''
    )
    Set-Content -LiteralPath $reportPath -Value $lines -Encoding utf8
}

if ($env:OS -ne 'Windows_NT') {
    throw 'This diagnostic script must run on Windows.'
}
if ($PSVersionTable.PSVersion.Major -lt 7) {
    throw 'PowerShell 7 or newer is required.'
}

New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$ApplicationPath = [IO.Path]::GetFullPath($ApplicationPath)
$script:logErrorSummary = 'not measured'
$script:hardwareRows = @()
$failure = $null

try {
    $os = Get-CimInstance Win32_OperatingSystem
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    $videoAdapters = @(
        Get-CimInstance Win32_VideoController |
            Select-Object -ExpandProperty Name
    )
    $totalRamGb = [math]::Round([double]$os.TotalVisibleMemorySize / 1MB, 2)
    $availableRamGb = [math]::Round([double]$os.FreePhysicalMemory / 1MB, 2)
    $osIsWindows11 = $os.Caption -match 'Windows 11' -and [int]$os.BuildNumber -ge 22000
    $script:hardwareRows = @(
        [pscustomobject]@{ Name = 'Operating system'; Value = "$($os.Caption), build $($os.BuildNumber)" }
        [pscustomobject]@{ Name = 'CPU'; Value = "$($cpu.Name), $($cpu.NumberOfCores) cores / $($cpu.NumberOfLogicalProcessors) logical processors" }
        [pscustomobject]@{ Name = 'Installed RAM'; Value = "$totalRamGb GiB" }
        [pscustomobject]@{ Name = 'Available RAM at start'; Value = "$availableRamGb GiB" }
        [pscustomobject]@{ Name = 'Display adapters'; Value = if ($videoAdapters.Count) { $videoAdapters -join ', ' } else { 'not detected' } }
        [pscustomobject]@{ Name = 'NVIDIA GPU inventory'; Value = 'see details below when nvidia-smi is installed' }
        [pscustomobject]@{ Name = 'Shared GPU memory'; Value = 'NOT MEASURED; not inferred from dedicated VRAM' }
    )
    Add-Check -Name 'Windows compatibility' -Status $(if ($osIsWindows11) { 'PASS' } else { 'INFO' }) `
        -Details "Detected $($os.Caption), build $($os.BuildNumber); the target is Windows 11."
    $nvidiaSmi = Get-Command nvidia-smi.exe -ErrorAction SilentlyContinue
    $nvidiaGpuNames = @()
    if ($nvidiaSmi) {
        $inventory = @(
            & $nvidiaSmi.Source `
                --query-gpu=name,memory.total,memory.used,memory.free,utilization.gpu,driver_version `
                --format=csv,noheader,nounits 2>$null
        )
        if ($LASTEXITCODE -eq 0 -and $inventory.Count -gt 0) {
            $gpuLines = foreach ($line in $inventory) {
                $parts = @("$line" -split ',\s*')
                if ($parts.Count -ge 6) {
                    $nvidiaGpuNames += $parts[0]
                    "$($parts[0]); VRAM total=$($parts[1]) MiB; used=$($parts[2]) MiB; free=$($parts[3]) MiB; GPU=$($parts[4])%; driver=$($parts[5])"
                }
            }
            $script:hardwareRows[-1].Value = $gpuLines -join ' | '
            Add-Check -Name 'NVIDIA telemetry' -Status 'PASS' -Details 'nvidia-smi returned GPU name, memory, utilization, and driver information.'
        } else {
            Add-Check -Name 'NVIDIA telemetry' -Status 'INFO' -Details 'nvidia-smi did not return GPU telemetry; VRAM and utilization are not measured.'
        }
    } else {
        Add-Check -Name 'NVIDIA telemetry' -Status 'INFO' -Details 'nvidia-smi is not installed or not on PATH; VRAM and utilization are not measured.'
    }
    $gpuNames = @($videoAdapters) + @($nvidiaGpuNames | Select-Object -Unique)
    Add-Check -Name 'Target hardware match' `
        -Status $(if ($totalRamGb -ge 15.5 -and ($gpuNames -join ' ') -match 'RTX 3050') { 'PASS' } else { 'INFO' }) `
        -Details "RAM=$totalRamGb GiB; GPU devices=$($gpuNames -join ', '); target is at least 16 GiB RAM with an RTX 3050."

    if (-not (Test-Path -LiteralPath $ApplicationPath -PathType Leaf)) {
        throw 'Fusion executable not found. Run this script from the portable package folder or pass -ApplicationPath.'
    }
    $buildInfoPath = Join-Path (Split-Path -Parent $ApplicationPath) 'BUILD-INFO.txt'
    $versionLine = if (Test-Path -LiteralPath $buildInfoPath -PathType Leaf) {
        Get-Content -LiteralPath $buildInfoPath |
            Where-Object { $_ -match '^package_version=' } |
            Select-Object -First 1
    } else {
        $null
    }
    $applicationVersion = if ($versionLine -match '^package_version=([0-9A-Za-z.+!-]+)$') {
        $Matches[1]
    } else {
        'NOT MEASURED; build metadata unavailable'
    }
    Add-Metric -Name 'Application version' -Value $applicationVersion
    Test-PackagedFileIntegrity -ExecutablePath $ApplicationPath

    $existingListener = @(
        Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue
    )
    if ($existingListener.Count -gt 0) {
        throw "Port $port is already in use. Close Fusion before running diagnostics; the script will not stop an existing process."
    }

    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class FusionDiagnosticsConsole
{
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    public delegate bool HandlerRoutine(uint controlType);
    private static readonly HandlerRoutine IgnoreCurrentProcessCtrlC = IgnoreCtrlC;
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool SetConsoleCtrlHandler(HandlerRoutine handler, bool add);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GenerateConsoleCtrlEvent(uint controlEvent, uint processGroupId);
    private static bool IgnoreCtrlC(uint controlType) { return controlType == 0 || controlType == 1; }
    public static bool SetIgnoreCtrlC(bool ignore) { return SetConsoleCtrlHandler(IgnoreCurrentProcessCtrlC, ignore); }
}
'@

    $script:startupAttempted = $true
    $script:fusionProcess = Start-Process `
        -FilePath $ApplicationPath `
        -PassThru `
        -NoNewWindow `
        -RedirectStandardOutput $stdoutPath `
        -RedirectStandardError $stderrPath
    $startupDeadline = (Get-Date).AddSeconds(90)
    $dashboardReady = $false
    while ((Get-Date) -lt $startupDeadline) {
        Add-ResourceSample
        if ($script:fusionProcess.HasExited) {
            break
        }
        try {
            $response = Invoke-WebRequest -Uri "$baseUrl/" -TimeoutSec 2
            if ($response.StatusCode -eq 200 -and $response.Content.Contains('DECEPTICON FUSION')) {
                $dashboardReady = $true
                break
            }
        } catch {
            # Continue until the startup deadline, while recording resource samples.
        }
        Start-Sleep -Milliseconds 500
    }
    if (-not $dashboardReady) {
        throw 'Fusion did not serve the expected dashboard on 127.0.0.1:8765 within 90 seconds.'
    }
    Add-Check -Name 'Application startup' -Status 'PASS' -Details 'The packaged app served the Fusion dashboard on 127.0.0.1:8765.'
    $script:startupCheckAdded = $true
    Add-Check -Name 'Loopback binding' -Status 'PASS' -Details 'The diagnostic connects only to 127.0.0.1; no non-loopback listener was requested.'

    $setup = Invoke-RestMethod -Uri "$baseUrl/api/setup" -TimeoutSec 10
    $smoke = Invoke-RestMethod -Uri "$baseUrl/api/setup/smoke" -Method Post -TimeoutSec 30
    $smokeFailures = @($smoke.checks | Where-Object { -not $_.passed })
    $failedNames = if ($smokeFailures.Count) {
        ($smokeFailures | ForEach-Object { $_.name }) -join ', '
    } else {
        'none'
    }
    Add-Check -Name 'Local dependency and database checks' `
        -Status $(if ($smoke.passed -and $smoke.external_requests -eq 0 -and $smoke.model_requests -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Details "Passed=$($smoke.passed); checks=$(@($smoke.checks).Count); failed=$($smokeFailures.Count) ($failedNames); external/model requests=$($smoke.external_requests)/$($smoke.model_requests); databases=$(@($setup.databases | Where-Object exists).Count)/$(@($setup.databases).Count)."

    Add-Metric -Name 'Installed system RAM' -Value "$totalRamGb GiB"
    Add-Metric -Name 'Available system RAM at start' -Value "$availableRamGb GiB"
    $models = Invoke-RestMethod -Uri "$baseUrl/api/models" -TimeoutSec 15
    $localProviders = @($models.providers | Where-Object { $_.enabled -and $_.is_local })
    $discoveredModels = @($models.models)
    $chatAssignment = Resolve-LocalAssignment -Models $models -Role 'defensive_security'
    $embeddingAssignment = Resolve-LocalAssignment -Models $models -Role 'embeddings'
    $chatModelInstalled = $false
    $embeddingModelInstalled = $false
    if ($RunLocalBenchmarks) {
        $chatModelInstalled = Test-InstalledLoopbackModel -Assignment $chatAssignment
        $embeddingModelInstalled = Test-InstalledLoopbackModel -Assignment $embeddingAssignment
    }
    $assignedRoles = @(
        $models.role_assignments.PSObject.Properties |
            Where-Object { $_.Value -and "$($_.Value)" -match ':' }
    )
    Add-Metric -Name 'Enabled loopback providers (configured)' -Value $localProviders.Count
    Add-Metric -Name 'Discovered model entries' -Value $discoveredModels.Count
    Add-Metric -Name 'Assigned model roles' -Value $assignedRoles.Count
    Add-Metric -Name 'Assigned chat model present in local provider inventory' `
        -Value $(if (-not $RunLocalBenchmarks) { 'NOT CHECKED; local benchmarks were not opted into' } elseif ($chatModelInstalled) { 'yes' } else { 'no or provider unavailable' })
    Add-Metric -Name 'Assigned embedding model present in local provider inventory' `
        -Value $(if (-not $RunLocalBenchmarks) { 'NOT CHECKED; local benchmarks were not opted into' } elseif ($embeddingModelInstalled) { 'yes' } else { 'no or provider unavailable' })
    Add-Check -Name 'Local provider availability' -Status 'INFO' `
        -Details "Found $($localProviders.Count) enabled loopback provider configurations and $($discoveredModels.Count) previously discovered model entries. Explicit benchmark mode checks provider inventories without downloading models."

    $knowledge = Invoke-RestMethod -Uri "$baseUrl/api/knowledge" -TimeoutSec 15
    $knowledgeDatasets = @($knowledge.datasets)
    $indexedChunks = ($knowledgeDatasets | Measure-Object -Property chunks -Sum).Sum
    $pendingEmbeddingChunks = ($knowledgeDatasets | Measure-Object -Property pending_chunks -Sum).Sum
    $indexingFailures = @($knowledgeDatasets | Where-Object { $_.embed_error }).Count
    Add-Metric -Name 'Knowledge-base dataset count' -Value $knowledgeDatasets.Count
    Add-Metric -Name 'Knowledge-base indexed chunks' -Value $(if ($null -eq $indexedChunks) { 0 } else { $indexedChunks })
    Add-Metric -Name 'Knowledge-base pending embedding chunks' -Value $(if ($null -eq $pendingEmbeddingChunks) { 0 } else { $pendingEmbeddingChunks })
    Add-Metric -Name 'Knowledge-base embedding failures' -Value $indexingFailures
    Add-Check -Name 'Knowledge-base health' -Status 'INFO' `
        -Details "Reported counts only; datasets=$($knowledgeDatasets.Count), indexed chunks=$(if ($null -eq $indexedChunks) { 0 } else { $indexedChunks }), pending embeddings=$(if ($null -eq $pendingEmbeddingChunks) { 0 } else { $pendingEmbeddingChunks }), indexing failures=$indexingFailures. Dataset names and document contents are excluded."
    Add-Metric -Name 'Citation validity and source support' `
        -Value 'NOT MEASURED; retrieval-only diagnostics do not generate answers or verify passage support'
    Add-Check -Name 'Citation support review' -Status 'NOT RUN' `
        -Details 'The diagnostic does not generate RAG answers or claim that retrieved passages support them.'

    if ($RunLocalBenchmarks -and $chatAssignment -and $chatModelInstalled) {
        $modelBody = @{
            provider_name = $chatAssignment.Provider
            model_id = $chatAssignment.Model
            runs = 1
        } | ConvertTo-Json -Compress
        $modelResult = Invoke-TrackedApiRequest `
            -Uri "$baseUrl/api/models/benchmark" `
            -Method 'Post' `
            -BodyJson $modelBody
        $run = @($modelResult.runs)[0]
        Add-Metric -Name 'Local chat model' -Value "$($modelResult.provider) / $($modelResult.model)"
        Add-Metric -Name 'Inference latency' -Value "$($run.latency_ms) ms"
        Add-Metric -Name 'Time to first token' -Value "$($run.time_to_first_token_ms) ms"
        Add-Metric -Name 'Tokens per second' -Value $run.tokens_per_second
        Add-Check -Name 'Local model benchmark' -Status 'PASS' -Details 'One fixed benign prompt ran through the assigned enabled loopback model; generated text was not saved.'
    } elseif ($RunLocalBenchmarks -and $chatAssignment) {
        Add-Check -Name 'Local model benchmark' -Status 'NOT RUN' -Details 'The assigned chat model was not confirmed in the enabled loopback provider inventory. No inference request or model download was made.'
        Add-Metric -Name 'Local inference latency, TTFT, tokens per second' -Value 'NOT MEASURED; assigned model was not confirmed installed'
    } elseif ($RunLocalBenchmarks) {
        Add-Check -Name 'Local model benchmark' -Status 'NOT RUN' -Details 'No enabled loopback model is assigned to defensive_security. The script did not download or select a model.'
        Add-Metric -Name 'Local inference latency, TTFT, tokens per second' -Value 'NOT MEASURED; no eligible local chat model is assigned'
    } else {
        Add-Check -Name 'Local model benchmark' -Status 'NOT RUN' -Details 'Pass -RunLocalBenchmarks to explicitly run one inference with an already-assigned local model.'
        Add-Metric -Name 'Local inference latency, TTFT, tokens per second' -Value 'not measured; model benchmark was not opted into'
    }

    if ($RunLocalBenchmarks -and $embeddingAssignment -and $embeddingModelInstalled) {
        $retrievalUri = "$baseUrl/api/knowledge/evaluate-retrieval?use_local_embeddings=true"
        $retrieval = Invoke-TrackedApiRequest -Uri $retrievalUri -Method 'Post'
        $mode = 'synthetic semantic retrieval'
    } else {
        $retrieval = Invoke-TrackedApiRequest `
            -Uri "$baseUrl/api/knowledge/evaluate-retrieval" `
            -Method 'Post'
        $mode = 'synthetic keyword retrieval'
    }
    $benchmark = $retrieval.benchmark
    Add-Metric -Name 'Retrieval evaluation mode' -Value $mode
    Add-Metric -Name 'Retrieval top-1 accuracy / recall@3' -Value "$($retrieval.top1_accuracy) / $($retrieval.recall_at_3)"
    Add-Metric -Name 'Synthetic document indexing' -Value "$($benchmark.synthetic_indexing_ms) ms"
    Add-Metric -Name 'Embedding indexing' -Value "$($benchmark.embedding_index_ms) ms"
    Add-Metric -Name 'Embedding chunks' -Value $benchmark.embedding_chunks
    Add-Metric -Name 'Embedding chunks per second' -Value $benchmark.embedding_chunks_per_second
    Add-Metric -Name 'Average / maximum retrieval latency' -Value "$($benchmark.retrieval_average_ms) / $($benchmark.retrieval_max_ms) ms"
    Add-Check -Name 'Synthetic RAG retrieval benchmark' -Status 'PASS' `
        -Details "Measured $($retrieval.fixtures) synthetic fixtures in temporary SQLite; no user knowledge-base documents were read or changed."

    if (-not $embeddingAssignment) {
        Add-Check -Name 'Local embedding benchmark' -Status 'NOT RUN' -Details 'No enabled loopback model is assigned to embeddings; the report contains keyword retrieval only.'
    } elseif (-not $RunLocalBenchmarks) {
        Add-Check -Name 'Local embedding benchmark' -Status 'NOT RUN' -Details 'Pass -RunLocalBenchmarks to run synthetic semantic retrieval with the already-assigned local embedding model.'
    } elseif (-not $embeddingModelInstalled) {
        Add-Check -Name 'Local embedding benchmark' -Status 'NOT RUN' -Details 'The assigned embedding model was not confirmed in the enabled loopback provider inventory. No embedding request or model download was made.'
    } else {
        Add-Check -Name 'Local embedding benchmark' -Status 'PASS' -Details "The assigned loopback embedding model processed $($benchmark.embedding_chunks) synthetic text chunks."
    }

    $errorPatterns = [ordered]@{
        'Traceback' = 'Traceback'
        'Missing dependency' = 'ModuleNotFoundError'
        'Import failure' = 'ImportError'
        'Error/Fatal marker' = '(?i)\b(ERROR|FATAL)\b'
    }
    $logSummary = foreach ($entry in $errorPatterns.GetEnumerator()) {
        $count = 0
        foreach ($path in @($stdoutPath, $stderrPath)) {
            if (Test-Path -LiteralPath $path) {
                $count += @(Select-String -LiteralPath $path -Pattern $entry.Value -AllMatches).Count
            }
        }
        "$($entry.Key): $count"
    }
    $script:logErrorSummary = $logSummary -join '; '
    Add-Check -Name 'Startup error and dependency log scan' -Status 'INFO' -Details $script:logErrorSummary
} catch {
    $failure = $_.Exception.Message
    if (-not $script:startupCheckAdded) {
        Add-Check -Name 'Application startup' `
            -Status $(if ($script:startupAttempted) { 'FAIL' } else { 'NOT RUN' }) `
            -Details $failure
        $script:startupCheckAdded = $true
    }
    Add-Check -Name 'Diagnostic execution' -Status 'FAIL' -Details $failure
} finally {
    if ($script:fusionProcess) {
        try {
            Stop-FusionGracefully
        } catch {
            Add-Check -Name 'Application shutdown' -Status 'FAIL' -Details $_.Exception.Message
            try {
                if (-not $script:fusionProcess.HasExited) {
                    Stop-Process -Id $script:fusionProcess.Id -Force -ErrorAction Stop
                    Add-Check -Name 'Emergency process cleanup' -Status 'INFO' -Details 'Graceful shutdown failed; the diagnostic-owned Fusion process was stopped to avoid leaving it running.'
                }
            } catch {
                Add-Check -Name 'Emergency process cleanup' -Status 'FAIL' -Details $_.Exception.Message
            }
        }
    }
    Add-ResourceSample
    $logCounts = foreach ($path in @($stdoutPath, $stderrPath)) {
        if (Test-Path -LiteralPath $path) {
            $content = Get-Content -LiteralPath $path -Raw -ErrorAction SilentlyContinue
            if ($content -match 'Traceback|ModuleNotFoundError|ImportError|(?i)\b(ERROR|FATAL)\b') {
                'Application logs contained one or more error indicators.'
            }
        }
    }
    if ($script:logErrorSummary -eq 'not measured') {
        $script:logErrorSummary = if ($logCounts) { $logCounts -join ' ' } else { 'No startup error indicators detected.' }
    }
    Remove-Item -LiteralPath $stdoutPath, $stderrPath -Force -ErrorAction SilentlyContinue
    $remainingLogs = @(
        @($stdoutPath, $stderrPath) |
            Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }
    )
    Add-Check -Name 'Temporary diagnostic log cleanup' `
        -Status $(if ($remainingLogs.Count -eq 0) { 'PASS' } else { 'INFO' }) `
        -Details $(if ($remainingLogs.Count -eq 0) {
            'Temporary startup logs were deleted after error indicators were counted.'
        } else {
            "Temporary startup log deletion did not complete for $($remainingLogs.Count) file(s); review before sharing."
        })
    try {
        Write-Report
    } catch {
        Write-Error "Could not write the diagnostic report: $($_.Exception.Message)"
    }
}

Write-Host "Diagnostic report: $reportPath"
$failedChecks = @($script:checks | Where-Object Status -eq 'FAIL')
foreach ($check in $failedChecks) {
    Write-Host "FAILED $($check.Name): $($check.Details)"
}
if ($failedChecks.Count -gt 0) {
    throw 'One or more diagnostic checks failed. Review the generated Markdown report.'
}
