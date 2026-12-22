# BUG-REDEDR-WIN2019: pool allocation and hook/kernel collection regression.
# Run elevated on Windows Server 2019 with the test-signing certificate installed.
[CmdletBinding()]
param(
    [ValidateSet('kernel', 'hook')]
    [string]$Mode = 'kernel',
    [string]$RedEdrDir = 'C:\RedEdr'
)

$ErrorActionPreference = 'Stop'
$rededrExe = Join-Path $RedEdrDir 'RedEdr.exe'
$driverPath = Join-Path $RedEdrDir 'RedEdrDriver\RedEdrDriver.sys'
$rededrProcess = $null
$targetProcess = $null

if ([Environment]::OSVersion.Version.Build -ne 17763) {
    throw 'BUG-REDEDR-WIN2019 requires Windows Server 2019 build 17763'
}
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this test elevated'
}
if (Get-Process -Name RedEdr -ErrorAction SilentlyContinue) {
    throw 'Stop the existing RedEdr collector before running this test'
}
if (Get-Service -Name RedEdr -ErrorAction SilentlyContinue) {
    throw 'Unload the existing RedEdr driver before running this test'
}
if ((Get-AuthenticodeSignature $driverPath).Status -ne 'Valid') {
    throw "The test-signed driver is not trusted: $driverPath"
}

try {
    $arguments = @('--etw', '--kernel')
    if ($Mode -eq 'hook') {
        $arguments += '--hook'
    }
    $arguments += @('--trace', 'notepad.exe')
    $rededrProcess = Start-Process -FilePath $rededrExe -ArgumentList $arguments -WorkingDirectory $RedEdrDir -WindowStyle Hidden -PassThru

    $stats = $null
    foreach ($attempt in 1..60) {
        try {
            $stats = Invoke-RestMethod -Uri 'http://127.0.0.1:8081/api/stats' -TimeoutSec 2
            break
        } catch {
            Start-Sleep -Milliseconds 250
        }
    }
    if ($null -eq $stats) {
        throw 'The RedEdr web API did not become ready'
    }

    $targetProcess = Start-Process -FilePath 'notepad.exe' -ArgumentList 'C:\Windows\win.ini' -PassThru
    $kernelEvents = @()
    $hookEvents = @()
    $events = @()
    $captureRetries = 0
    $lastCaptureError = $null
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
        Start-Sleep -Milliseconds 500
        try {
            $eventResponse = Invoke-RestMethod -Uri 'http://127.0.0.1:8081/api/logs/rededr' -TimeoutSec 5
        } catch {
            $captureRetries++
            $lastCaptureError = $_.Exception.Message
            Start-Sleep -Milliseconds 250
            continue
        }
        $events = @($eventResponse | ForEach-Object { $_ })
        $kernelEvents = @($events | Where-Object { $_.type -eq 'kernel' -and [int64]$_.pid -eq $targetProcess.Id })
        $hookEvents = @($events | Where-Object {
            $_.type -eq 'dll' -and [int64]$_.pid -eq $targetProcess.Id -and
            $_.func -like 'Nt*' -and $null -ne $_.callstack -and $_.callstack.Count -gt 0 -and
            @($_.callstack | Where-Object { $_.addr_info -like 'RedEdrDll.dll:*' }).Count -gt 0 -and
            @($_.callstack | Where-Object {
                $_.state -ne 4096 -or $_.page_addr -eq 0 -or $_.size -eq 0 -or -not $_.protect -or -not $_.type
            }).Count -eq 0
        })
    } while (($kernelEvents.Count -eq 0 -or ($Mode -eq 'hook' -and $hookEvents.Count -eq 0)) -and [DateTime]::UtcNow -lt $deadline)

    $stats = Invoke-RestMethod -Uri 'http://127.0.0.1:8081/api/stats' -TimeoutSec 5
    $metadata = @($events | Where-Object { $_.type -eq 'meta' })[0]
    $targetDllEvents = @($events | Where-Object { $_.type -eq 'dll' -and [int64]$_.pid -eq $targetProcess.Id })
    $rededrModule = Get-Process -Id $targetProcess.Id -Module -ErrorAction Stop | Where-Object { $_.ModuleName -eq 'RedEdrDll.dll' } | Select-Object -First 1
    $rededrFrames = @()
    if ($null -ne $rededrModule) {
        $moduleBase = [uint64]$rededrModule.BaseAddress.ToInt64()
        $moduleEnd = $moduleBase + [uint64]$rededrModule.ModuleMemorySize
        $rededrFrames = @($targetDllEvents | ForEach-Object { $_.callstack } | Where-Object {
            $null -ne $_.addr -and [uint64]$_.addr -ge $moduleBase -and [uint64]$_.addr -lt $moduleEnd
        })
    }
    $unresolvedRededrFrames = @($rededrFrames | Where-Object { $_.addr_info -eq 'NOT_IMAGE' -or [string]::IsNullOrEmpty($_.addr_info) })
    $checks = [ordered]@{
        service_running = (Get-Service -Name RedEdr).Status -eq 'Running'
        kernel_enabled = $metadata.do_kernel -eq $true
        hook_matches_mode = $metadata.do_hook -eq ($Mode -eq 'hook')
        etwti_disabled = $metadata.do_etwti -eq $false
        kernel_events_for_target = $kernelEvents.Count -gt 0
        kernel_counter = $stats.num_kernel -gt 0
        dll_events_with_callstack = $Mode -ne 'hook' -or ($hookEvents.Count -gt 0 -and $stats.num_dll -gt 0)
    }
    $result = [ordered]@{
        bug_id = 'BUG-REDEDR-WIN2019'
        test_case = "Server2019-$Mode"
        mode = $Mode
        os_build = [Environment]::OSVersion.Version.Build
        driver_sha256 = (Get-FileHash $driverPath -Algorithm SHA256).Hash.ToLowerInvariant()
        rededr_pid = $rededrProcess.Id
        target_pid = $targetProcess.Id
        stats = $stats
        kernel_event_count = $kernelEvents.Count
        hook_event_with_callstack_count = $hookEvents.Count
        dll_event_count = $targetDllEvents.Count
        dll_events_with_any_callstack_count = @($targetDllEvents | Where-Object { $null -ne $_.callstack -and $_.callstack.Count -gt 0 }).Count
        rededr_module_present = $null -ne $rededrModule
        rededr_module_base = if ($null -ne $rededrModule) { [uint64]$rededrModule.BaseAddress.ToInt64() } else { 0 }
        rededr_module_size = if ($null -ne $rededrModule) { [uint64]$rededrModule.ModuleMemorySize } else { 0 }
        rededr_frame_count = $rededrFrames.Count
        rededr_unresolved_frame_count = $unresolvedRededrFrames.Count
        rededr_frame_samples = @($rededrFrames | Select-Object -First 8 addr, addr_info, page_addr, size, state, protect, type)
        capture_retries = $captureRetries
        last_capture_error = $lastCaptureError
        checks = $checks
        passed = -not ($checks.Values -contains $false)
    }
    $resultPath = Join-Path $env:TEMP "RedEdr-BUG-REDEDR-WIN2019-$Mode.json"
    $result | ConvertTo-Json -Depth 8 | Set-Content -Path $resultPath -Encoding UTF8
    $result | ConvertTo-Json -Depth 8 -Compress
    if (-not $result.passed) {
        throw "BUG-REDEDR-WIN2019 regression failed; evidence: $resultPath"
    }
    Write-Host "BUG-REDEDR-WIN2019 $Mode passed; evidence: $resultPath"
} finally {
    if ($null -ne $targetProcess -and -not $targetProcess.HasExited) {
        Stop-Process -Id $targetProcess.Id -Force
    }
    if (Get-Service -Name RedEdr -ErrorAction SilentlyContinue) {
        & $rededrExe --krnunload | Out-Null
    }
    if ($null -ne $rededrProcess -and -not $rededrProcess.HasExited) {
        Stop-Process -Id $rededrProcess.Id -Force
    }
}
