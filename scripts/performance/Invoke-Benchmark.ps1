[CmdletBinding()]
param(
    [string]$Device = "",
    [string]$ModuleId = "zygisksu",
    [string[]]$Variant = @("userland", "lkm-default", "lkm-no-mnt", "lkm-no-kprobe"),
    [string]$ZipPath = "",
    [switch]$SkipBuild,
    [switch]$SkipInstall,
    [switch]$SkipReboot,
    [switch]$ForceReboot,
    [switch]$KeepLastVariant,
    [switch]$NoRestore,
    [switch]$NoStayAwake,
    [switch]$NoLogBufferChange,
    [switch]$PlanOnly,
    [string]$AppsFile = (Join-Path $PSScriptRoot "apps-quick.txt"),
    [int]$AppIterations = 1,
    [int]$WarmupLaunches = 0,
    [double]$InterLaunchSeconds = 0.25,
    [int]$IdleSeconds = 10,
    [int]$ProcReadIterations = 100,
    [int]$SettleSeconds = 90,
    [int]$SettlingSampleSeconds = 30,
    [int]$SteadyTimeoutSeconds = 900,
    [int]$SteadyWindowSeconds = 2,
    [int]$SteadyWindows = 3,
    [double]$SteadyCpuPercent = 8.0,
    [double]$LaunchCpuPercent = 8.0,
    [int]$LaunchCpuSampleMs = 250,
    [int]$LaunchCpuRetries = 2,
    [int]$StopAppsSettleMs = 150,
    [int]$MaxVariantSeconds = 180,
    [switch]$StopAllBeforeLaunch = $true,
    [int]$MinApps = 6,
    [int]$BootTimeoutSeconds = 240,
    [int]$StatusTimeoutSeconds = 180,
    [int]$MaxThermalStatus = 1,
    [string]$OutputRoot = (Join-Path $PSScriptRoot "../../build/perf"),
    [string]$ReportPath = (Join-Path $PSScriptRoot "../../docs/performance-baseline.md"),
    [switch]$GuardStats,
    [int]$Arm64Api = 26
)

$ErrorActionPreference = "Stop"
Import-Module (Join-Path $PSScriptRoot "PerfCommon.psm1") -Force -DisableNameChecking

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "../..")).Path
$moduleDir = Get-ModulePath -ModuleId $ModuleId
$tracerShell = Get-TracerShell -ModuleId $ModuleId
$deviceSerial = Set-PerfDevice -Device $Device

function Resolve-RepoPath {
    param([Parameter(Mandatory)][string]$Path)
    if ([System.IO.Path]::IsPathRooted($Path)) {
        return $Path
    }
    return (Join-Path $repoRoot $Path)
}

function Get-VariantTable {
    $defaults = [ordered]@{
        lifecycle = "1"
        path_hide = "0"
        path_hide_min_uid = "10000"
        mnt_guard = "1"
        vma_hide = "1"
        fd_hide = "1"
        hide_module = "1"
        root_manager = "auto"
        respect_app_profile = "1"
        userspace_cleanup = "auto"
    }
    $specs = [ordered]@{
        "userland" = [pscustomobject]@{
            Description = "kernel features off; polling lifecycle fallback"
            Overrides = [ordered]@{
                lifecycle = "0"; path_hide = "0"; mnt_guard = "0"
                vma_hide = "0"; fd_hide = "0"; hide_module = "0"
                userspace_cleanup = "userspace"
            }
            ExpectKernel = $false
            ExpectMntGuard = $false
            ExpectModuleVisible = $false
        }
        "lkm-default" = [pscustomobject]@{
            Description = "release defaults"
            Overrides = [ordered]@{}
            ExpectKernel = $true
            ExpectMntGuard = $true
            ExpectModuleVisible = $false
        }
        "lkm-no-mnt" = [pscustomobject]@{
            Description = "mnt_guard disabled"
            Overrides = [ordered]@{ mnt_guard = "0" }
            ExpectKernel = $true
            ExpectMntGuard = $false
            ExpectModuleVisible = $false
        }
        "lkm-no-kprobe" = [pscustomobject]@{
            Description = "vma_hide and fd_hide disabled"
            Overrides = [ordered]@{ vma_hide = "0"; fd_hide = "0" }
            ExpectKernel = $true
            ExpectMntGuard = $true
            ExpectModuleVisible = $false
        }
        "lkm-no-hidden" = [pscustomobject]@{
            Description = "hide_module disabled"
            Overrides = [ordered]@{ hide_module = "0" }
            ExpectKernel = $true
            ExpectMntGuard = $true
            ExpectModuleVisible = $true
        }
    }

    $table = [ordered]@{}
    foreach ($name in $specs.Keys) {
        $settings = [ordered]@{}
        foreach ($key in $defaults.Keys) { $settings[$key] = $defaults[$key] }
        foreach ($key in $specs[$name].Overrides.Keys) { $settings[$key] = $specs[$name].Overrides[$key] }
        $table[$name] = [pscustomobject]@{
            Name = $name
            Description = $specs[$name].Description
            Settings = $settings
            ExpectKernel = $specs[$name].ExpectKernel
            ExpectMntGuard = $specs[$name].ExpectMntGuard
            ExpectModuleVisible = $specs[$name].ExpectModuleVisible
        }
    }
    return $table
}

$variantTable = Get-VariantTable
foreach ($name in $Variant) {
    if (-not $variantTable.Contains($name)) {
        throw "unknown variant '$name'; expected: $($variantTable.Keys -join ', ')"
    }
}
if ($SkipReboot -and $Variant.Count -gt 1) {
    throw "-SkipReboot only supports one variant"
}

function Get-ConfigLines {
    $lines = Invoke-AdbSu -Command "cat '$moduleDir/kernel-modules.conf' 2>/dev/null" -AllowFailure
    if ($lines.Count -eq 0) {
        throw "cannot read $moduleDir/kernel-modules.conf"
    }
    return @($lines)
}

function Set-ConfigLines {
    param(
        [string[]]$Lines,
        [System.Collections.IDictionary]$Settings
    )

    $result = [System.Collections.Generic.List[string]]::new()
    $seen = @{}
    foreach ($line in $Lines) {
        $key = $null
        if ($line -match '^\s*([A-Za-z0-9_]+)\s*=') {
            $key = $matches[1]
        }
        if ($key -and $Settings.Contains($key)) {
            $result.Add("$key=$($Settings[$key])")
            $seen[$key] = $true
        } else {
            $result.Add($line)
        }
    }
    foreach ($key in $Settings.Keys) {
        if (-not $seen.ContainsKey($key)) {
            $result.Add("$key=$($Settings[$key])")
        }
    }
    return $result.ToArray()
}

function Apply-ConfigLines {
    param(
        [string[]]$Lines,
        [string]$RecordPath
    )

    Save-TextFile -Path $RecordPath -Lines $Lines
    $remote = "/data/local/tmp/neozygisk-kernel-modules.conf"
    Invoke-Adb -Arguments @("push", $RecordPath, $remote) | Out-Null
    $command = "cat '$remote' > '$moduleDir/kernel-modules.conf'; chmod 644 '$moduleDir/kernel-modules.conf'; restorecon -RF '$moduleDir/kernel-modules.conf' 2>/dev/null || true"
    Invoke-AdbSu -Command $command | Out-Null
}

function Assert-ConfigSettings {
    param([System.Collections.IDictionary]$Settings)

    $lines = Get-ConfigLines
    $actual = [ordered]@{}
    foreach ($line in $lines) {
        if ($line -match '^\s*([A-Za-z0-9_]+)\s*=\s*(.*?)\s*$') {
            $actual[$matches[1]] = $matches[2]
        }
    }
    foreach ($key in $Settings.Keys) {
        if (-not $actual.Contains($key) -or $actual[$key] -ne $Settings[$key]) {
            throw "config mismatch for ${key}: expected $($Settings[$key]), got $($actual[$key])"
        }
    }
}

function Test-ConfigSettings {
    param(
        [string[]]$Lines,
        [System.Collections.IDictionary]$Settings
    )

    $actual = [ordered]@{}
    foreach ($line in $Lines) {
        if ($line -match '^\s*([A-Za-z0-9_]+)\s*=\s*(.*?)\s*$') {
            $actual[$matches[1]] = $matches[2]
        }
    }
    foreach ($key in $Settings.Keys) {
        if (-not $actual.Contains($key) -or $actual[$key] -ne $Settings[$key]) {
            return $false
        }
    }
    return $true
}

function Get-ModuleVisible {
    $output = Invoke-AdbSu -Command "grep -q '^neozygisk_kernel ' /proc/modules && echo yes || echo no" -AllowFailure
    return (($output | Select-Object -Last 1) -join "").Trim() -eq "yes"
}

function Get-KernelState {
    $ping = Test-KernelPing -ModuleId $ModuleId
    $kernelText = Get-KernelStatus -ModuleId $ModuleId
    $sections = ConvertFrom-SectionedStatus -Lines $kernelText
    $mntEnabled = Get-SectionValue -Sections $sections -Section "mnt_guard" -Key "enabled" -Default $null
    $lifecycleEnabled = Get-SectionValue -Sections $sections -Section "lifecycle" -Key "enabled" -Default $null
    $moduleVisible = Get-ModuleVisible
    return [pscustomobject]@{
        PingOk = $ping.Ok
        PingExitCode = $ping.ExitCode
        ModuleVisible = $moduleVisible
        MntGuardEnabled = $mntEnabled
        LifecycleEnabled = $lifecycleEnabled
        Sections = $sections
        RawText = $kernelText
    }
}

function Test-VariantState {
    param($Expected)

    $state = Get-KernelState
    $kernelReady = if ($Expected.ExpectKernel) { $state.PingOk } else { -not $state.PingOk }
    $mntReady = if ($Expected.ExpectMntGuard) {
        $state.MntGuardEnabled -eq "1"
    } else {
        $null -eq $state.MntGuardEnabled
    }
    $hiddenReady = $state.ModuleVisible -eq $Expected.ExpectModuleVisible
    return [pscustomobject]@{
        Ready = $kernelReady -and $mntReady -and $hiddenReady
        KernelReady = $kernelReady
        MntReady = $mntReady
        HiddenReady = $hiddenReady
        State = $state
    }
}

function Get-StatusSnapshot {
    $raw = Get-RawStatus -ModuleId $ModuleId
    $summary = Get-StatusSummary -Lines $raw
    return [pscustomobject]@{
        Raw = $raw
        Summary = $summary
    }
}

function Wait-ForStatus {
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $snapshot = Wait-Until -TimeoutSeconds $StatusTimeoutSeconds -PollMilliseconds 500 -Description "NeoZygisk status" -Condition {
        $current = Get-StatusSnapshot
        if ($current.Summary.Ok) { return $current }
    }
    return [pscustomobject]@{
        Snapshot = $snapshot
        ElapsedMs = $watch.Elapsed.TotalMilliseconds
    }
}

function Wait-ForVariant {
    param($Expected)

    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $state = Wait-Until -TimeoutSeconds $StatusTimeoutSeconds -PollMilliseconds 500 -Description "variant $($Expected.Name)" -Condition {
        $current = Test-VariantState -Expected $Expected
        if ($current.Ready) { return $current }
    }
    return [pscustomobject]@{
        State = $state
        ElapsedMs = $watch.Elapsed.TotalMilliseconds
    }
}

function Convert-LogcatTimestamp {
    param([string]$Stamp, [int]$Year)

    try {
        $value = [datetime]::ParseExact(
            "$Year-$Stamp", "yyyy-MM-dd HH:mm:ss.fff",
            [System.Globalization.CultureInfo]::InvariantCulture
        )
        if ($value -gt (Get-Date).AddDays(1)) {
            $value = $value.AddYears(-1)
        }
        return $value
    } catch {
        return $null
    }
}

function Get-LogcatTimeline {
    param([string[]]$Lines, [int]$Year)

    $entries = @()
    foreach ($line in $Lines) {
        if ($line -match '^(\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3})\s+\d+\s+\d+\s+[VDIWEF]\s+(\S+)\s*:\s*(.*)$') {
            if ($matches[2] -eq "zygisk-core64") {
                $entries += [pscustomobject]@{
                    Timestamp = $matches[1]
                    Time = Convert-LogcatTimestamp -Stamp $matches[1] -Year $Year
                    Message = $matches[3]
                }
            }
        }
    }

    $monitor = @($entries | Where-Object { $_.Message -match 'start tracing init' } | Select-Object -First 1)
    $attach = @($entries | Where-Object { $_.Message -match 'attaching to pid \d+ in .* mode|starting early library injection|starting late library injection' } | Select-Object -First 1)
    $injected = @($entries | Where-Object { $_.Message -match 'injected pid \d+ and detached' } | Select-Object -Last 1)

    $monitorToAttachMs = $null
    if ($monitor.Count -gt 0 -and $attach.Count -gt 0 -and $monitor[0].Time -and $attach[0].Time) {
        $monitorToAttachMs = ($attach[0].Time - $monitor[0].Time).TotalMilliseconds
    }
    $attachToInjectedMs = $null
    if ($attach.Count -gt 0 -and $injected.Count -gt 0 -and $attach[0].Time -and $injected[0].Time) {
        $attachToInjectedMs = ($injected[0].Time - $attach[0].Time).TotalMilliseconds
    }

    return [pscustomobject]@{
        MonitorStart = if ($monitor.Count -gt 0) { $monitor[0].Timestamp } else { $null }
        FirstAttach = if ($attach.Count -gt 0) { $attach[0].Timestamp } else { $null }
        LastInjected = if ($injected.Count -gt 0) { $injected[0].Timestamp } else { $null }
        MonitorToAttachMs = $monitorToAttachMs
        AttachToInjectedMs = $attachToInjectedMs
    }
}

function Invoke-RebootCycle {
    param($Expected)

    $bootIdBefore = ((Invoke-Adb -Arguments @("shell", "cat", "/proc/sys/kernel/random/boot_id") -AllowFailure) -join "").Trim()
    if (-not $bootIdBefore) {
        throw "cannot read the current boot id"
    }
    $startedAt = Get-UtcTimestamp
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    Invoke-Adb -Arguments @("reboot") -AllowFailure | Out-Null
    Start-Sleep -Seconds 3

    Wait-Until -TimeoutSeconds $BootTimeoutSeconds -PollMilliseconds 1000 -Description "adb online" -Condition {
        $result = Invoke-AdbResult -Arguments @("get-state")
        if ($result.ExitCode -eq 0 -and (($result.Output -join "").Trim() -eq "device")) { return $true }
    } | Out-Null
    $adbOnlineMs = $watch.Elapsed.TotalMilliseconds

    $logcatYear = (Get-Date).Year
    $logcatLines = Invoke-Adb -Arguments @("logcat", "-d", "-b", "all", "-v", "threadtime") -AllowFailure
    $bootCompletedMs = $null
    $bootCompletedAt = $null
    $bootIdAfter = $null
    $bootState = Wait-Until -TimeoutSeconds $BootTimeoutSeconds -PollMilliseconds 1000 -Description "sys.boot_completed" -Condition {
        $boot = (Get-DeviceProp -Name "sys.boot_completed")
        $id = ((Invoke-Adb -Arguments @("shell", "cat", "/proc/sys/kernel/random/boot_id") -AllowFailure) -join "").Trim()
        if ($boot -eq "1" -and $id -and $id -ne $bootIdBefore) {
            return [pscustomobject]@{ BootId = $id }
        }
    }
    $bootIdAfter = $bootState.BootId
    $bootCompletedMs = $watch.Elapsed.TotalMilliseconds
    $bootCompletedAt = Get-UtcTimestamp
    $logcatSize = Invoke-Adb -Arguments @("shell", "logcat", "-g") -AllowFailure
    $logcatLines += @(Invoke-Adb -Arguments @("logcat", "-d", "-b", "all", "-v", "threadtime") -AllowFailure)

    $statusResult = Wait-ForStatus
    $statusOkMs = $watch.Elapsed.TotalMilliseconds
    $statusOkAt = Get-UtcTimestamp
    $variantResult = Wait-ForVariant -Expected $Expected
    $variantReadyMs = $watch.Elapsed.TotalMilliseconds

    return [pscustomobject]@{
        StartedAtUtc = $startedAt
        BootIdBefore = $bootIdBefore
        BootIdAfter = $bootIdAfter
        AdbOnlineMs = $adbOnlineMs
        BootCompletedMs = $bootCompletedMs
        BootCompletedAtUtc = $bootCompletedAt
        StatusOkMs = $statusOkMs
        StatusOkAtUtc = $statusOkAt
        StatusOkElapsedAfterBootMs = $statusOkMs - $bootCompletedMs
        VariantReadyMs = $variantReadyMs
        VariantReadyElapsedAfterStatusMs = $variantReadyMs - $statusOkMs
        Status = $statusResult.Snapshot.Summary
        StatusRaw = $statusResult.Snapshot.Raw
        VariantState = $variantResult.State
        LogcatTimeline = Get-LogcatTimeline -Lines $logcatLines -Year $logcatYear
        LogcatSize = $logcatSize
        LogcatLines = $logcatLines
    }
}

function Get-CurrentBootRecord {
    param(
        $Expected,
        $VariantState,
        $StatusSnapshot
    )

    $bootId = ((Invoke-Adb -Arguments @("shell", "cat", "/proc/sys/kernel/random/boot_id") -AllowFailure) -join "").Trim()
    return [pscustomobject]@{
        StartedAtUtc = Get-UtcTimestamp
        ReusedCurrentBoot = $true
        BootIdBefore = $bootId
        BootIdAfter = $bootId
        AdbOnlineMs = $null
        BootCompletedMs = $null
        BootCompletedAtUtc = $null
        StatusOkMs = $null
        StatusOkAtUtc = Get-UtcTimestamp
        StatusOkElapsedAfterBootMs = $null
        VariantReadyMs = $null
        VariantReadyElapsedAfterStatusMs = $null
        Status = $StatusSnapshot.Summary
        StatusRaw = $StatusSnapshot.Raw
        VariantState = $VariantState
        LogcatTimeline = $null
        LogcatSize = $null
        LogcatLines = @()
    }
}

function Wait-ForThermal {
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $state = Get-ThermalState
    while ($null -ne $state.Status -and $state.Status -gt $MaxThermalStatus -and $watch.Elapsed.TotalSeconds -lt 180) {
        Start-Sleep -Seconds 10
        $state = Get-ThermalState
    }
    return $state
}

function Stop-BenchmarkApps {
    param($Apps)

    Stop-AppPackages -Packages @($Apps | ForEach-Object { $_.Package })
    Start-Sleep -Milliseconds $StopAppsSettleMs
}

function Get-SystemSnapshot {
    $busy = Get-CpuBusySample -Milliseconds ($SteadyWindowSeconds * 1000)
    return [pscustomobject]@{
        CapturedAtUtc = Get-UtcTimestamp
        UptimeSeconds = Get-SystemUptimeSeconds
        CpuBusyPercent = $busy.BusyPercent
        Load = Get-LoadAverage
        Thermal = Get-ThermalState
        HeavyProcesses = @(Get-HeavyProcessLines)
        TopProcesses = @(Get-TopProcessLines -Count 5)
        Screen = Get-ScreenState
    }
}

function Wait-ForSystemSteady {
    param(
        [string]$VariantName,
        [string]$OutputPath,
        $Apps
    )

    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $settling = [System.Collections.Generic.List[object]]::new()
    $quietGates = [System.Collections.Generic.List[object]]::new()
    $lastSnapshot = $null
    while ($watch.Elapsed.TotalSeconds -lt $SteadyTimeoutSeconds) {
        $snapshot = Get-SystemSnapshot
        $lastSnapshot = $snapshot
        $settling.Add($snapshot)
        Write-Output ("[{0}] steady settle t={1:N0}s busy={2:N1}% load1={3} heavy={4}" -f `
            $VariantName, $watch.Elapsed.TotalSeconds, $snapshot.CpuBusyPercent, $snapshot.Load.Load1, $snapshot.HeavyProcesses.Count)

        if ($watch.Elapsed.TotalSeconds -lt $SettleSeconds) {
            $remaining = $SettleSeconds - $watch.Elapsed.TotalSeconds
            $sleep = [math]::Max(1, [math]::Min($SettlingSampleSeconds, [math]::Ceiling($remaining)))
            Start-Sleep -Seconds $sleep
            continue
        }

        Ensure-DeviceReadyForBenchmark
        Stop-BenchmarkApps -Apps $Apps
        $samples = @()
        for ($index = 0; $index -lt $SteadyWindows; $index++) {
            $samples += Get-CpuBusySample -Milliseconds ($SteadyWindowSeconds * 1000)
        }
        $values = @($samples | ForEach-Object { $_.BusyPercent })
        $maximum = ($values | Measure-Object -Maximum).Maximum
        $minimum = ($values | Measure-Object -Minimum).Minimum
        $mean = ($values | Measure-Object -Average).Average
        $heavy = @(Get-HeavyProcessLines)
        $thermal = Get-ThermalState
        $screen = Get-ScreenState
        $thermalOk = $null -eq $thermal.Status -or $thermal.Status -le $MaxThermalStatus
        $pass = $maximum -le $SteadyCpuPercent -and $heavy.Count -eq 0 -and $thermalOk -and $screen.Awake -and $screen.Unlocked
        $gate = [pscustomobject]@{
            CapturedAtUtc = Get-UtcTimestamp
            Samples = $samples
            MinBusyPercent = $minimum
            MeanBusyPercent = $mean
            MaxBusyPercent = $maximum
            ThresholdPercent = $SteadyCpuPercent
            HeavyProcesses = $heavy
            Thermal = $thermal
            Screen = $screen
            Pass = $pass
        }
        $quietGates.Add($gate)
        Write-JsonFile -Path $OutputPath -Value ([pscustomobject]@{
            Variant = $VariantName
            SettleSeconds = $SettleSeconds
            Settling = $settling
            QuietGates = $quietGates
            Pass = $pass
        })
        Write-Output ("[{0}] quiet gate max={1:N1}% mean={2:N1}% threshold={3:N1}% heavy={4} pass={5}" -f `
            $VariantName, $maximum, $mean, $SteadyCpuPercent, $heavy.Count, $pass)

        if ($pass) {
            return [pscustomobject]@{
                Pass = $true
                ElapsedSeconds = $watch.Elapsed.TotalSeconds
                Settling = $settling
                QuietGates = $quietGates
                LastSnapshot = $lastSnapshot
            }
        }
        Start-Sleep -Seconds 5
    }

    Write-JsonFile -Path $OutputPath -Value ([pscustomobject]@{
        Variant = $VariantName
        SettleSeconds = $SettleSeconds
        Settling = $settling
        QuietGates = $quietGates
        Pass = $false
    })
    throw "system did not reach a quiet window for $VariantName within $SteadyTimeoutSeconds s"
}

function Get-ShuffledApps {
    param($Apps, [int]$Seed)

    $list = @($Apps)
    $random = [System.Random]::new($Seed)
    for ($index = $list.Count - 1; $index -gt 0; $index--) {
        $swap = $random.Next($index + 1)
        $value = $list[$index]
        $list[$index] = $list[$swap]
        $list[$swap] = $value
    }
    return $list
}

function Get-AppCatalog {
    param([string]$Path)

    $resolvedPath = Resolve-RepoPath -Path $Path
    if (-not (Test-Path -LiteralPath $resolvedPath)) {
        throw "apps file not found: $resolvedPath"
    }
    $packages = @(
        Get-Content -LiteralPath $resolvedPath |
            ForEach-Object { $_.Trim() } |
            Where-Object { $_ -and -not $_.StartsWith("#") }
    )
    $catalog = @()
    $missing = @()
    foreach ($package in $packages) {
        $component = Resolve-LauncherComponent -Package $package
        if (-not $component) {
            $missing += $package
            continue
        }
        $catalog += [pscustomobject]@{
            Package = $package
            Component = $component
            VersionName = Get-AppVersion -Package $package
            Uid = Get-PackageUid -Package $package
        }
    }
    return [pscustomobject]@{
        Path = $resolvedPath
        Packages = $packages
        Apps = $catalog
        Missing = $missing
    }
}

function Invoke-AppLaunch {
    param(
        $App,
        $AllApps,
        [double]$CpuPercent,
        [int]$CpuSampleMs,
        [int]$CpuRetries,
        [switch]$StopAllBeforeLaunch
    )

    $busyBefore = $null
    $stopRetries = 0
    $attempts = [math]::Max(1, $CpuRetries)
    for ($cpuAttempt = 1; $cpuAttempt -le $attempts; $cpuAttempt++) {
        if ($StopAllBeforeLaunch) {
            Stop-BenchmarkApps -Apps $AllApps
        } else {
            Invoke-Adb -Arguments @("shell", "am", "force-stop", $App.Package) -AllowFailure | Out-Null
            Start-Sleep -Milliseconds $StopAppsSettleMs
        }
        $busyBefore = Get-CpuBusySample -Milliseconds $CpuSampleMs
        if ($busyBefore.BusyPercent -le $CpuPercent) {
            break
        }
        $stopRetries = $cpuAttempt
    }

    $last = $null
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        if ($attempt -gt 1) {
            if ($StopAllBeforeLaunch) {
                Stop-BenchmarkApps -Apps $AllApps
            } else {
                Invoke-Adb -Arguments @("shell", "am", "force-stop", $App.Package) -AllowFailure | Out-Null
                Start-Sleep -Milliseconds $StopAppsSettleMs
            }
            $busyBefore = Get-CpuBusySample -Milliseconds $CpuSampleMs
        }
        $output = Invoke-Adb -Arguments @("shell", "timeout", "20", "am", "start", "-W", "-n", $App.Component) -AllowFailure
        $text = $output -join "`n"
        $status = if ($text -match 'Status:\s*(\S+)') { $matches[1] } else { "" }
        $launchState = if ($text -match 'LaunchState:\s*(\S+)') { $matches[1] } else { "" }
        $totalMs = if ($text -match 'TotalTime:\s*(-?\d+)') { [int]$matches[1] } else { $null }
        $waitMs = if ($text -match 'WaitTime:\s*(-?\d+)') { [int]$matches[1] } else { $null }
        $last = [pscustomobject]@{
            Package = $App.Package
            Component = $App.Component
            Status = $status
            LaunchState = $launchState
            TotalMs = $totalMs
            WaitMs = $waitMs
            Attempt = $attempt
            BusyBeforePercent = if ($busyBefore) { $busyBefore.BusyPercent } else { $null }
            StopRetries = $stopRetries
            Contaminated = if ($busyBefore) { $busyBefore.BusyPercent -gt $CpuPercent } else { $true }
            Raw = $text
        }
        if ($status -eq "ok" -and $launchState -eq "COLD") {
            return $last
        }
        if ($attempt -lt 2) {
            Start-Sleep -Seconds 1
        }
    }
    return $last
}

function Measure-AppLaunches {
    param(
        [string]$VariantName,
        $Apps,
        [int]$Iterations,
        [int]$Warmups,
        [double]$InterLaunchSeconds,
        [double]$CpuPercent,
        [int]$CpuSampleMs,
        [int]$CpuRetries,
        [int]$VariantSeed,
        [switch]$StopAllBeforeLaunch,
        [string]$OutputPath
    )

    Stop-BenchmarkApps -Apps $Apps
    $rows = [System.Collections.Generic.List[object]]::new()
    for ($warmup = 1; $warmup -le $Warmups; $warmup++) {
        foreach ($app in (Get-ShuffledApps -Apps $Apps -Seed ($VariantSeed + $warmup * 104729))) {
            Invoke-AppLaunch -App $app -AllApps $Apps -CpuPercent $CpuPercent `
                -CpuSampleMs $CpuSampleMs -CpuRetries $CpuRetries -StopAllBeforeLaunch:$StopAllBeforeLaunch | Out-Null
            Start-Sleep -Milliseconds 400
        }
    }

    for ($iteration = 1; $iteration -le $Iterations; $iteration++) {
        $order = 0
        foreach ($app in (Get-ShuffledApps -Apps $Apps -Seed ($VariantSeed + $iteration * 7919))) {
            $order++
            $result = Invoke-AppLaunch -App $app -AllApps $Apps -CpuPercent $CpuPercent `
                -CpuSampleMs $CpuSampleMs -CpuRetries $CpuRetries -StopAllBeforeLaunch:$StopAllBeforeLaunch
            $rows.Add([pscustomobject]@{
                Variant = $VariantName
                Iteration = $iteration
                Order = $order
                Package = $result.Package
                Component = $result.Component
                Status = $result.Status
                LaunchState = $result.LaunchState
                TotalMs = $result.TotalMs
                WaitMs = $result.WaitMs
                Attempt = $result.Attempt
                BusyBeforePercent = $result.BusyBeforePercent
                StopRetries = $result.StopRetries
                Contaminated = $result.Contaminated
                Raw = $result.Raw
            })
            Start-Sleep -Milliseconds ([int]($InterLaunchSeconds * 1000))
        }
    }
    $rows | Export-Csv -LiteralPath $OutputPath -Encoding utf8
    return $rows
}

function Get-ProcReadUid {
    param($Apps)
    $withUid = @($Apps | Where-Object { $null -ne $_.Uid } | Select-Object -First 1)
    if ($withUid.Count -eq 0) { return $null }
    return [int]$withUid[0].Uid
}

function Get-ProcReadTool {
    $ndkRoot = Join-Path $env:ANDROID_HOME "ndk"
    if (-not (Test-Path -LiteralPath $ndkRoot)) {
        $ndkRoot = Join-Path $env:ANDROID_SDK_ROOT "ndk"
    }
    if (-not (Test-Path -LiteralPath $ndkRoot)) {
        throw "Android NDK not found; set ANDROID_HOME"
    }
    $ndk = @(
        Get-ChildItem -LiteralPath $ndkRoot -Directory |
            Sort-Object { [version]($_.Name -replace '[^0-9.].*$', '') } -Descending |
            Select-Object -First 1
    )
    if ($ndk.Count -eq 0) {
        throw "no Android NDK under $ndkRoot"
    }
    $compiler = Join-Path $ndk[0].FullName "toolchains/llvm/prebuilt/windows-x86_64/bin/aarch64-linux-android$Arm64Api-clang.cmd"
    if (-not (Test-Path -LiteralPath $compiler)) {
        throw "NDK compiler not found: $compiler"
    }
    $source = Join-Path $PSScriptRoot "proc_read_bench.c"
    $outputDir = Join-Path $repoRoot "build/perf/tools"
    New-Item -ItemType Directory -Force -Path $outputDir | Out-Null
    $output = Join-Path $outputDir "neozygisk-proc-read"
    & $compiler -O2 -Wall -Wextra -static -o $output $source
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $output)) {
        & $compiler -O2 -Wall -Wextra -o $output $source
    }
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $output)) {
        throw "failed to build proc_read_bench.c"
    }
    return $output
}

function Invoke-ProcReadBench {
    param(
        [string]$ToolPath,
        [int]$Iterations,
        [int]$Uid,
        [string]$OutputPath
    )

    $remote = "/data/local/tmp/neozygisk-proc-read"
    Invoke-Adb -Arguments @("push", $ToolPath, $remote) | Out-Null
    Invoke-Adb -Arguments @("shell", "chmod", "755", $remote) | Out-Null

    $command = "$remote --iterations $Iterations"
    if ($Uid -gt 0) {
        $command += " --uid $Uid"
    }
    $result = Invoke-AdbSuResult -Command $command
    $uidFallback = $false
    if ($result.ExitCode -ne 0 -and $Uid -gt 0) {
        $command = "$remote --iterations $Iterations"
        $result = Invoke-AdbSuResult -Command $command
        $uidFallback = $true
    }
    Save-TextFile -Path $OutputPath -Lines $result.Output
    return [pscustomobject]@{
        ExitCode = $result.ExitCode
        Uid = if ($uidFallback) { 0 } else { $Uid }
        UidFallback = $uidFallback
        Lines = $result.Output
    }
}

function Measure-Idle {
    param(
        [int]$Seconds,
        [int]$ClockTicks,
        $Apps,
        [string]$OutputPath
    )

    Stop-BenchmarkApps -Apps $Apps
    $pids = Get-ZygiskProcessIds
    if ($pids.Monitor.Count -eq 0 -or $pids.Daemon.Count -eq 0) {
        throw "monitor or daemon process is missing"
    }
    $tracked = @($pids.Monitor[0], $pids.Daemon[0]) + @($pids.Companions)
    $batteryStart = Get-BatteryState
    $thermalStart = Get-ThermalState
    $systemStart = Get-CpuBusySample -Milliseconds 2000
    $loadStart = Get-LoadAverage
    $topStart = @(Get-TopProcessLines -Count 5)
    if ($ClockTicks -le 0) { throw "Invalid CLK_TCK" }
    $startedAt = Get-UtcTimestamp
    $before = Read-ProcessCounters -ProcessIds $tracked
    Start-Sleep -Seconds $Seconds
    $after = Read-ProcessCounters -ProcessIds $tracked
    $uptimeStart = $before.Uptime
    $uptimeEnd = $after.Uptime
    if ($uptimeEnd -le $uptimeStart) { throw "Invalid idle window" }
    $batteryEnd = Get-BatteryState
    $thermalEnd = Get-ThermalState
    $systemEnd = Get-CpuBusySample -Milliseconds 2000
    $loadEnd = Get-LoadAverage
    $topEnd = @(Get-TopProcessLines -Count 5)
    $heavyEnd = @(Get-HeavyProcessLines)

    $rows = @()
    for ($index = 0; $index -lt $tracked.Count; $index++) {
        $processId = [int]$tracked[$index]
        $start = $before.Samples[$processId]
        $end = $after.Samples[$processId]
        if (!$start -or !$end -or $start.StartTicks -ne $end.StartTicks) {
            throw "Missing or replaced idle process $processId"
        }
        $userMs = ($end.UserTicks - $start.UserTicks) * 1000.0 / $ClockTicks
        $systemMs = ($end.SystemTicks - $start.SystemTicks) * 1000.0 / $ClockTicks
        $memory = Read-ProcessMemory -ProcessId $processId
        $rows += [pscustomobject]@{
            ProcessId = $tracked[$index]
            Role = if ($index -eq 0) { "monitor" } elseif ($index -eq 1) { "daemon" } else { "companion" }
            UserCpuMs = $userMs
            SystemCpuMs = $systemMs
            CpuMs = $userMs + $systemMs
            PssKb = $memory.PssKb
            RssKb = $memory.RssKb
            Threads = $end.Threads
            FdCount = $memory.FdCount
        }
    }
    $result = [pscustomobject]@{
        Seconds = $Seconds
        ElapsedSeconds = $uptimeEnd - $uptimeStart
        StartedAtUtc = $startedAt
        ProcessRows = $rows
        MonitorCpuMs = ($rows | Where-Object { $_.Role -eq "monitor" } | Measure-Object -Property CpuMs -Sum).Sum
        DaemonCpuMs = ($rows | Where-Object { $_.Role -eq "daemon" } | Measure-Object -Property CpuMs -Sum).Sum
        CompanionCpuMs = ($rows | Where-Object { $_.Role -eq "companion" } | Measure-Object -Property CpuMs -Sum).Sum
        MonitorPssKb = ($rows | Where-Object { $_.Role -eq "monitor" } | Measure-Object -Property PssKb -Sum).Sum
        DaemonPssKb = ($rows | Where-Object { $_.Role -eq "daemon" } | Measure-Object -Property PssKb -Sum).Sum
        CompanionPssKb = ($rows | Where-Object { $_.Role -eq "companion" } | Measure-Object -Property PssKb -Sum).Sum
        CompanionCount = @($rows | Where-Object { $_.Role -eq "companion" }).Count
        BatteryStart = $batteryStart
        BatteryEnd = $batteryEnd
        ThermalStart = $thermalStart
        ThermalEnd = $thermalEnd
        SystemBusyStart = $systemStart
        SystemBusyEnd = $systemEnd
        LoadStart = $loadStart
        LoadEnd = $loadEnd
        TopStart = $topStart
        TopEnd = $topEnd
        HeavyEnd = $heavyEnd
        UptimeStart = $uptimeStart
        UptimeEnd = $uptimeEnd
    }
    Write-JsonFile -Path $OutputPath -Value $result
    return $result
}

function Get-NumericDelta {
    param($Before, $After)
    if ($null -eq $Before -or $null -eq $After) { return $null }
    try { return [double]$After - [double]$Before } catch { return $null }
}

function Get-KernelSnapshot {
    $text = Get-KernelStatus -ModuleId $ModuleId
    return [pscustomobject]@{
        CapturedAtUtc = Get-UtcTimestamp
        Text = $text
        Sections = ConvertFrom-SectionedStatus -Lines $text
    }
}

function Get-KernelCounterDeltas {
    param($Before, $After)

    $keys = @(
        "calls", "namespaces", "mounts_privatized", "mounts_removed", "normalize_failures",
        "residual_mounts", "unmount_failures", "unmount_shared_skips", "unmount_root_skips",
        "unmount_locked_skips", "unmount_overflow", "dpath_failures", "unmount_passes",
        "skipped_atomic", "skipped_system_daemons", "setuid_unmounted", "setuid_exempt_skips",
        "setuid_initns_skips", "setuid_tw_failures", "clean_pid_calls", "skipped_no_storage",
        "pending_namespaces", "pending_overflow", "deferred_normalized", "deferred_timeouts",
        "deferred_dropped", "lock_checks", "lock_namespace_sem_held",
        "lock_namespace_sem_self_held", "lock_namespace_sem_other_held", "lock_mount_hash_held",
        "guarded_namespaces", "scanned_mounts", "candidate_mounts", "skipped_no_candidates",
        "guard_ns", "guard_ns_total_us", "guard_ns_max_us"
    )
    $result = [ordered]@{}
    foreach ($key in $keys) {
        $beforeValue = Get-SectionValue -Sections $Before.Sections -Section "mnt_guard" -Key $key -Default $null
        $afterValue = Get-SectionValue -Sections $After.Sections -Section "mnt_guard" -Key $key -Default $null
        $result[$key] = [ordered]@{
            Before = $beforeValue
            After = $afterValue
            Delta = if ($key -eq "guard_ns_max_us") {
                if ($null -ne $afterValue) { [double]$afterValue } else { $null }
            } else {
                Get-NumericDelta -Before $beforeValue -After $afterValue
            }
        }
    }
    return [pscustomobject]$result
}

function Get-LifecycleDeltas {
    param($Before, $After)

    $keys = @("fork_events", "exec_events", "exit_events", "dropped", "track_dropped", "tracked")
    $result = [ordered]@{}
    foreach ($key in $keys) {
        $beforeValue = Get-SectionValue -Sections $Before.Sections -Section "lifecycle" -Key $key -Default $null
        $afterValue = Get-SectionValue -Sections $After.Sections -Section "lifecycle" -Key $key -Default $null
        $result[$key] = [ordered]@{
            Before = $beforeValue
            After = $afterValue
            Delta = if ($key -eq "guard_ns_max_us") {
                if ($null -ne $afterValue) { [double]$afterValue } else { $null }
            } else {
                Get-NumericDelta -Before $beforeValue -After $afterValue
            }
        }
    }
    return [pscustomobject]$result
}

function Get-GitInfo {
    $commit = (git -C $repoRoot rev-parse HEAD 2>$null)
    $short = (git -C $repoRoot rev-parse --short HEAD 2>$null)
    $branch = (git -C $repoRoot branch --show-current 2>$null)
    $status = @(git -C $repoRoot status --porcelain 2>$null)
    return [pscustomobject]@{
        Commit = $commit
        ShortCommit = $short
        Branch = $branch
        Dirty = $status.Count -gt 0
        Status = $status
    }
}

function Get-LogBufferProperties {
    return [ordered]@{
        "main" = Get-DeviceProp -Name "persist.logd.size"
        "system" = Get-DeviceProp -Name "persist.logd.size.system"
        "crash" = Get-DeviceProp -Name "persist.logd.size.crash"
    }
}

function Set-LogBufferProperties {
    param([System.Collections.IDictionary]$Values)

    foreach ($key in $Values.Keys) {
        $property = switch ($key) {
            "main" { "persist.logd.size" }
            "system" { "persist.logd.size.system" }
            "crash" { "persist.logd.size.crash" }
            default { throw "unknown log buffer key: $key" }
        }
        $value = $Values[$key]
        if ($null -eq $value) { $value = "" }
        Invoke-AdbSu -Command "setprop '$property' '$value'" -AllowFailure | Out-Null
    }
}

function Get-ZipSelection {
    if ($ZipPath) {
        $resolved = Resolve-RepoPath -Path $ZipPath
        if (-not (Test-Path -LiteralPath $resolved)) { throw "ZIP not found: $resolved" }
        return Get-Item -LiteralPath $resolved
    }
    $releaseDir = Join-Path $repoRoot "module/build/outputs/release"
    $zips = @()
    if (Test-Path -LiteralPath $releaseDir) {
        $zips = @(Get-ChildItem -LiteralPath $releaseDir -Filter "NeoZygisk-*-release.zip" | Sort-Object LastWriteTime -Descending)
    }
    if ($zips.Count -gt 0 -and $SkipBuild) {
        return $zips[0]
    }
    if ($SkipBuild) {
        throw "no release ZIP and -SkipBuild was requested"
    }
    Push-Location $repoRoot
    try {
        & .\gradlew.bat :module:zipRelease --console=plain
        if ($LASTEXITCODE -ne 0) { throw "Gradle build failed" }
    } finally {
        Pop-Location
    }
    $zips = @(Get-ChildItem -LiteralPath $releaseDir -Filter "NeoZygisk-*-release.zip" | Sort-Object LastWriteTime -Descending)
    if ($zips.Count -eq 0) { throw "build produced no release ZIP" }
    return $zips[0]
}

function Install-ModuleZip {
    param([string]$Path)

    $remote = "/data/local/tmp/neozygisk-benchmark.zip"
    Invoke-Adb -Arguments @("push", $Path, $remote) | Out-Null
    $command = @"
if [ -x /data/adb/ksu/bin/ksud ]; then
  /data/adb/ksu/bin/ksud module install '$remote'
elif [ -x /data/adb/apd ]; then
  /data/adb/apd module install '$remote'
elif command -v magisk >/dev/null 2>&1; then
  magisk --install-module '$remote'
else
  echo 'no supported root manager installer' >&2
  exit 127
fi
"@
    $result = Invoke-AdbSuResult -Command $command
    if ($result.ExitCode -ne 0) {
        throw "module install failed ($($result.ExitCode)):`n$($result.Output -join "`n")"
    }
    return $result.Output
}

function Get-AppListForPlan {
    param([string]$Path)
    $resolved = Resolve-RepoPath -Path $Path
    $packages = @(
        Get-Content -LiteralPath $resolved |
            ForEach-Object { $_.Trim() } |
            Where-Object { $_ -and -not $_.StartsWith("#") }
    )
    $rows = @()
    foreach ($package in $packages) {
        $component = Resolve-LauncherComponent -Package $package
        $rows += [pscustomobject]@{
            Package = $package
            Component = if ($component) { $component } else { "MISSING" }
        }
    }
    return $rows
}

if ($PlanOnly) {
    Write-Output "device: $deviceSerial"
    Write-Output "module: $moduleDir"
    Write-Output "commit: $((Get-GitInfo).ShortCommit)"
    if ($ZipPath) {
        Write-Output "zip: $((Resolve-RepoPath -Path $ZipPath))"
    } elseif (Test-Path -LiteralPath (Join-Path $repoRoot "module/build/outputs/release")) {
        $latest = Get-ChildItem -LiteralPath (Join-Path $repoRoot "module/build/outputs/release") -Filter "NeoZygisk-*-release.zip" -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($latest) { Write-Output "zip: $($latest.FullName)" }
    }
    Write-Output ""
    $variantTable.Values |
        Where-Object { $Variant -contains $_.Name } |
        Select-Object Name, Description, ExpectKernel, ExpectMntGuard, ExpectModuleVisible |
        Format-Table -AutoSize | Out-String | Write-Output
    Write-Output "apps:"
    Get-AppListForPlan -Path $AppsFile | Format-Table -AutoSize | Out-String | Write-Output
    return
}

if ($AppIterations -le 0 -or $ProcReadIterations -le 0 -or $IdleSeconds -lt 0) {
    throw "AppIterations and ProcReadIterations must be positive; IdleSeconds must be non-negative"
}

$runStamp = Get-Date -Format "yyyyMMdd-HHmmss"
$runDir = Join-Path (Resolve-RepoPath -Path $OutputRoot) $runStamp
New-Item -ItemType Directory -Force -Path $runDir | Out-Null

$gitInfo = Get-GitInfo
$startedAt = Get-UtcTimestamp
$originalConfig = Get-ConfigLines
$baselineConfig = $originalConfig
$configModified = $false
$stayAwakeOriginal = $null
$stayAwakeChanged = $false
$logBufferOriginal = $null
$logBufferChanged = $false
$animationOriginal = $null
$animationChanged = $false
$runError = $null
$variantResults = @()
$zip = $null
$appCatalog = $null
$procTool = $null
$environment = $null

try {
    if (-not $NoStayAwake) {
        $stayAwakeOriginal = Get-StayAwakeSetting
        Set-StayAwake -Enabled $true -OriginalValue $stayAwakeOriginal
        $stayAwakeChanged = $true
    }

    if (-not $SkipInstall) {
        $zip = Get-ZipSelection
        $installOutput = Install-ModuleZip -Path $zip.FullName
        Save-TextFile -Path (Join-Path $runDir "install.txt") -Lines $installOutput
        $baselineConfig = Get-ConfigLines
    } elseif ($ZipPath) {
        $zip = Get-ZipSelection
    }

    if (-not $NoLogBufferChange -and -not $SkipReboot) {
        $logBufferOriginal = Get-LogBufferProperties
        Set-LogBufferProperties -Values ([ordered]@{ main = "16M"; system = "8M"; crash = "2M" })
        $logBufferChanged = $true
    }

    $animationOriginal = Get-AnimationSettings
    Set-AnimationSettings -Values ([ordered]@{
        window_animation_scale = "0"
        transition_animation_scale = "0"
        animator_duration_scale = "0"
    })
    $animationChanged = $true

    $appCatalog = Get-AppCatalog -Path $AppsFile
    if ($appCatalog.Apps.Count -lt $MinApps) {
        throw "only $($appCatalog.Apps.Count) benchmark apps resolved; need at least $MinApps"
    }
    $procTool = Get-ProcReadTool
    $environment = Get-DeviceEnvironment -ModuleId $ModuleId -BenchmarkPackages @($appCatalog.Apps.Package)
    $environment | Add-Member -NotePropertyName Git -NotePropertyValue $gitInfo
    $environment | Add-Member -NotePropertyName ZipPath -NotePropertyValue $(if ($zip) { $zip.FullName } else { $null })
    $environment | Add-Member -NotePropertyName ZipSha256 -NotePropertyValue $(if ($zip) { Get-FileSha256 -Path $zip.FullName } else { $null })
    $environment | Add-Member -NotePropertyName AnimationSettings -NotePropertyValue $animationOriginal
    $environment | Add-Member -NotePropertyName AppCatalog -NotePropertyValue $appCatalog
    $environment | Add-Member -NotePropertyName Variants -NotePropertyValue @($variantTable.Values | Where-Object { $Variant -contains $_.Name })
    Write-JsonFile -Path (Join-Path $runDir "environment.json") -Value $environment
    Save-TextFile -Path (Join-Path $runDir "original-kernel-modules.conf") -Lines $originalConfig

    foreach ($variantName in $Variant) {
        $spec = $variantTable[$variantName]
        $variantDir = Join-Path $runDir $variantName
        New-Item -ItemType Directory -Force -Path $variantDir | Out-Null
        $currentConfig = Get-ConfigLines
        $configMatches = Test-ConfigSettings -Lines $currentConfig -Settings $spec.Settings
        $currentStatus = Get-StatusSnapshot
        $currentVariant = Test-VariantState -Expected $spec
        $reuseCurrentBoot = -not $ForceReboot -and $currentVariant.Ready -and $currentStatus.Summary.Ok -and ($configMatches -or $variantName -eq "userland")

        if ($reuseCurrentBoot) {
            Write-Output "[$variantName] current boot already matches; skipping reboot"
            if (-not $configMatches) {
                $variantConfig = Set-ConfigLines -Lines $baselineConfig -Settings $spec.Settings
                Apply-ConfigLines -Lines $variantConfig -RecordPath (Join-Path $variantDir "kernel-modules.conf")
                $configModified = $true
                Assert-ConfigSettings -Settings $spec.Settings
                $currentConfig = Get-ConfigLines
            }
            Save-TextFile -Path (Join-Path $variantDir "kernel-modules.conf") -Lines $currentConfig
            $boot = Get-CurrentBootRecord -Expected $spec -VariantState $currentVariant -StatusSnapshot $currentStatus
        } else {
            if ($SkipReboot) {
                throw "current boot does not match variant $variantName and -SkipReboot was requested"
            }
            Write-Output "[$variantName] applying config and rebooting"
            $variantConfig = Set-ConfigLines -Lines $baselineConfig -Settings $spec.Settings
            Apply-ConfigLines -Lines $variantConfig -RecordPath (Join-Path $variantDir "kernel-modules.conf")
            $configModified = $true
            Assert-ConfigSettings -Settings $spec.Settings
            $boot = Invoke-RebootCycle -Expected $spec
        }
        Save-TextFile -Path (Join-Path $variantDir "boot-logcat.txt") -Lines $boot.LogcatLines
        Save-TextFile -Path (Join-Path $variantDir "status-raw.txt") -Lines $boot.StatusRaw
        Save-TextFile -Path (Join-Path $variantDir "kernel-status.txt") -Lines $boot.VariantState.State.RawText
        $bootForJson = $boot | Select-Object -Property * -ExcludeProperty LogcatLines, StatusRaw, VariantState
        $bootForJson | Add-Member -NotePropertyName KernelState -NotePropertyValue ([pscustomobject]@{
            PingOk = $boot.VariantState.State.PingOk
            ModuleVisible = $boot.VariantState.State.ModuleVisible
            MntGuardEnabled = $boot.VariantState.State.MntGuardEnabled
            LifecycleEnabled = $boot.VariantState.State.LifecycleEnabled
            Sections = $boot.VariantState.State.Sections
        })
        Write-JsonFile -Path (Join-Path $variantDir "boot.json") -Value $bootForJson

        Ensure-DeviceReadyForBenchmark
        $variantWatch = [System.Diagnostics.Stopwatch]::StartNew()
        Write-Output "[$variantName] waiting ${SettleSeconds}s for boot settling, then requiring a quiet window (<= $SteadyCpuPercent% for $SteadyWindows x ${SteadyWindowSeconds}s)"
        $steady = Wait-ForSystemSteady -VariantName $variantName `
            -OutputPath (Join-Path $variantDir "steady.json") -Apps $appCatalog.Apps
        $thermal = Wait-ForThermal
        $screen = Get-ScreenState
        Write-Output "[$variantName] thermal=$($thermal.Status) max_cpu=$($thermal.MaxCpuTemperature) screen=$($screen.Awake)/$($screen.Unlocked)"
        $guardStatsEnabled = $false
        if ($GuardStats -and $spec.ExpectMntGuard) {
            $guardCmd = $tracerShell + '"$tracer" kernel-cmd mnt_guard "guard_stats reset" && "$tracer" kernel-cmd mnt_guard "guard_stats on"'
            $guardEnableRes = Invoke-AdbSuResult -Command $guardCmd
            if ($guardEnableRes.ExitCode -ne 0) {
                Write-Warning "[$variantName] failed to enable guard_stats (exit $($guardEnableRes.ExitCode))"
            } else {
                $verifySnap = Get-KernelSnapshot
                $guardFlag = Get-SectionValue -Sections $verifySnap.Sections -Section "mnt_guard" -Key "guard_stats" -Default $null
                if ($guardFlag -eq "1") {
                    $guardStatsEnabled = $true
                    Write-Output "[$variantName] guard_stats enabled for this measurement window"
                } else {
                    Write-Warning "[$variantName] guard_stats did not report active (guard_stats=$guardFlag)"
                }
            }
        }

        try {
            $kernelBefore = Get-KernelSnapshot
            Save-TextFile -Path (Join-Path $variantDir "kernel-before-apps.txt") -Lines $kernelBefore.Text
            $batteryBefore = Get-BatteryState

            Write-Output "[$variantName] idle measurement for $IdleSeconds s"
            $idle = Measure-Idle -Seconds $IdleSeconds -ClockTicks $environment.ClockTicks `
                -Apps $appCatalog.Apps -OutputPath (Join-Path $variantDir "idle.json")
            if ($variantWatch.Elapsed.TotalSeconds -gt $MaxVariantSeconds) {
                throw "variant $variantName exceeded ${MaxVariantSeconds}s after idle"
            }

            $kernelAfterIdle = Get-KernelSnapshot
            Save-TextFile -Path (Join-Path $variantDir "kernel-after-idle.txt") -Lines $kernelAfterIdle.Text
            $idleDeltas = [pscustomobject]@{
                MntGuard = Get-KernelCounterDeltas -Before $kernelBefore -After $kernelAfterIdle
                Lifecycle = Get-LifecycleDeltas -Before $kernelBefore -After $kernelAfterIdle
            }
            Write-JsonFile -Path (Join-Path $variantDir "kernel-idle-deltas.json") -Value $idleDeltas

            Stop-BenchmarkApps -Apps $appCatalog.Apps
            $procBusyBefore = Get-CpuBusySample -Milliseconds 500
            $procUid = Get-ProcReadUid -Apps $appCatalog.Apps
            Write-Output "[$variantName] /proc read microbenchmark uid=$procUid"
            $procResult = Invoke-ProcReadBench -ToolPath $procTool -Iterations $ProcReadIterations `
                -Uid $procUid -OutputPath (Join-Path $variantDir "proc-read.csv")
            $procBusyAfter = Get-CpuBusySample -Milliseconds 500
            if ($variantWatch.Elapsed.TotalSeconds -gt $MaxVariantSeconds) {
                throw "variant $variantName exceeded ${MaxVariantSeconds}s after /proc reads"
            }
            Write-JsonFile -Path (Join-Path $variantDir "proc-read-meta.json") -Value ([pscustomobject]@{
                ExitCode = $procResult.ExitCode
                Uid = $procResult.Uid
                UidFallback = $procResult.UidFallback
                Iterations = $ProcReadIterations
                SystemBusyBefore = $procBusyBefore
                SystemBusyAfter = $procBusyAfter
            })

            Write-Output "[$variantName] app cold starts: $($appCatalog.Apps.Count) apps x $AppIterations iterations, quiet gate <= $LaunchCpuPercent%"
            $variantOrdinal = [array]::IndexOf([string[]]$Variant, $variantName)
            $appRows = Measure-AppLaunches -VariantName $variantName -Apps $appCatalog.Apps `
                -Iterations $AppIterations -Warmups $WarmupLaunches -InterLaunchSeconds $InterLaunchSeconds `
                -CpuPercent $LaunchCpuPercent -CpuSampleMs $LaunchCpuSampleMs -CpuRetries $LaunchCpuRetries `
                -StopAllBeforeLaunch:$StopAllBeforeLaunch `
                -VariantSeed (40000 + $variantOrdinal * 1000) `
                -OutputPath (Join-Path $variantDir "apps.csv")

            $kernelAfter = Get-KernelSnapshot
            Save-TextFile -Path (Join-Path $variantDir "kernel-after-apps.txt") -Lines $kernelAfter.Text
            $appDeltas = [pscustomobject]@{
                MntGuard = Get-KernelCounterDeltas -Before $kernelAfterIdle -After $kernelAfter
                Lifecycle = Get-LifecycleDeltas -Before $kernelAfterIdle -After $kernelAfter
            }
            Write-JsonFile -Path (Join-Path $variantDir "kernel-app-deltas.json") -Value $appDeltas
            Stop-BenchmarkApps -Apps $appCatalog.Apps

            $finalStatus = Get-StatusSnapshot
            Save-TextFile -Path (Join-Path $variantDir "status-final.txt") -Lines $finalStatus.Raw
        } finally {
            if ($guardStatsEnabled) {
                $guardOffRes = Invoke-AdbSuResult -Command ($tracerShell + '"$tracer" kernel-cmd mnt_guard "guard_stats off"')
                if ($guardOffRes.ExitCode -ne 0) {
                    Write-Warning "[$variantName] failed to disable guard_stats (exit $($guardOffRes.ExitCode))"
                }
            }
        }
        $variantSeconds = $variantWatch.Elapsed.TotalSeconds
        if ($variantSeconds -gt $MaxVariantSeconds) {
            throw "variant $variantName measured ${variantSeconds}s, over the ${MaxVariantSeconds}s budget"
        }
        $variantResult = [pscustomobject]@{
            Name = $variantName
            Description = $spec.Description
            Settings = $spec.Settings
            ExpectKernel = $spec.ExpectKernel
            ExpectMntGuard = $spec.ExpectMntGuard
            ExpectModuleVisible = $spec.ExpectModuleVisible
            MeasurementSeconds = $variantSeconds
            Boot = $bootForJson
            Steady = [pscustomobject]@{
                Pass = $steady.Pass
                ElapsedSeconds = $steady.ElapsedSeconds
                FinalGate = @($steady.QuietGates)[-1]
            }
            AppRows = $appRows
            AppDeltas = $appDeltas
            ProcRead = $procResult
            Idle = $idle
            IdleDeltas = $idleDeltas
            FinalStatus = $finalStatus.Summary
            Thermal = $thermal
            Screen = $screen
            BatteryBefore = $batteryBefore
        }
        Write-JsonFile -Path (Join-Path $variantDir "variant.json") -Value $variantResult
        $variantResults += $variantResult
    }

    Write-Output "[restore] restoring the baseline kernel-modules.conf"
    Apply-ConfigLines -Lines $baselineConfig -RecordPath (Join-Path $runDir "restored-kernel-modules.conf")
    $configModified = $false
    if ($animationChanged) {
        Set-AnimationSettings -Values $animationOriginal
        $animationChanged = $false
    }
    if ($logBufferChanged) {
        Set-LogBufferProperties -Values $logBufferOriginal
        $logBufferChanged = $false
    }
    if ($stayAwakeChanged) {
        Set-StayAwake -Enabled $false -OriginalValue $stayAwakeOriginal
        $stayAwakeChanged = $false
    }
    if (-not $KeepLastVariant -and -not $SkipReboot) {
        $restoreStatus = Get-StatusSnapshot
        $restoreState = Test-VariantState -Expected $variantTable["lkm-default"]
        $lastVariantName = if ($variantResults.Count -gt 0) { $variantResults[-1].Name } else { "" }
        if ($restoreState.Ready -and $restoreStatus.Summary.Ok -and $lastVariantName -eq "lkm-default") {
            Write-Output "[restore] current boot already matches lkm-default; skipping reboot"
        } else {
            Write-Output "[restore] cold boot"
            $null = Invoke-RebootCycle -Expected $variantTable["lkm-default"]
            $null = Wait-ForThermal
        }
    }

    $run = [pscustomobject]@{
        SchemaVersion = 1
        StartedAtUtc = $startedAt
        EndedAtUtc = Get-UtcTimestamp
        Device = $deviceSerial
        ModuleId = $ModuleId
        Git = $gitInfo
        ZipPath = if ($zip) { $zip.FullName } else { $null }
        ZipSha256 = if ($zip) { Get-FileSha256 -Path $zip.FullName } else { $null }
        Parameters = [pscustomobject]@{
            Variants = $Variant
            AppIterations = $AppIterations
            WarmupLaunches = $WarmupLaunches
            InterLaunchSeconds = $InterLaunchSeconds
            IdleSeconds = $IdleSeconds
            ProcReadIterations = $ProcReadIterations
            SettleSeconds = $SettleSeconds
            SteadyTimeoutSeconds = $SteadyTimeoutSeconds
            SteadyWindowSeconds = $SteadyWindowSeconds
            SteadyWindows = $SteadyWindows
            SteadyCpuPercent = $SteadyCpuPercent
            LaunchCpuPercent = $LaunchCpuPercent
            LaunchCpuSampleMs = $LaunchCpuSampleMs
            LaunchCpuRetries = $LaunchCpuRetries
            MaxVariantSeconds = $MaxVariantSeconds
            MinApps = $MinApps
            GuardStats = [bool]$GuardStats
        }
        Apps = $appCatalog
        Variants = $variantResults
        ReportPath = (Resolve-RepoPath -Path $ReportPath)
    }
    Write-JsonFile -Path (Join-Path $runDir "run.json") -Value $run

    & (Join-Path $PSScriptRoot "New-BenchmarkReport.ps1") -RunDirectory $runDir -OutputPath (Resolve-RepoPath -Path $ReportPath)
    Write-Output "baseline complete: $runDir"
    Write-Output "report: $((Resolve-RepoPath -Path $ReportPath))"
} catch {
    $runError = $_
    $errorText = $_ | Out-String
    Save-TextFile -Path (Join-Path $runDir "error.txt") -Lines @($errorText)
    Write-Error $errorText
} finally {
    if ($configModified -and -not $NoRestore) {
        try {
            Apply-ConfigLines -Lines $baselineConfig -RecordPath (Join-Path $runDir "restored-on-failure-kernel-modules.conf")
            $configModified = $false
        } catch {
            Write-Warning "failed to restore kernel-modules.conf: $_"
        }
    }
    if ($stayAwakeChanged) {
        try {
            Set-StayAwake -Enabled $false -OriginalValue $stayAwakeOriginal
        } catch {
            Write-Warning "failed to restore stay-awake setting: $_"
        }
    }
    if ($logBufferChanged) {
        try {
            Set-LogBufferProperties -Values $logBufferOriginal
        } catch {
            Write-Warning "failed to restore log buffer properties: $_"
        }
    }
    if ($animationChanged) {
        try {
            Set-AnimationSettings -Values $animationOriginal
        } catch {
            Write-Warning "failed to restore animation settings: $_"
        }
    }
    $status = if ($runError) { "failed" } else { "completed" }
    $summaryPath = Join-Path $runDir "run.json"
    if (Test-Path -LiteralPath $summaryPath) {
        $summary = Get-Content -LiteralPath $summaryPath -Raw | ConvertFrom-Json
        $summary | Add-Member -NotePropertyName Status -NotePropertyValue $status -Force
        if ($runError) {
            $summary | Add-Member -NotePropertyName Error -NotePropertyValue ($runError | Out-String) -Force
        }
        Write-JsonFile -Path $summaryPath -Value $summary
    } else {
        Write-JsonFile -Path $summaryPath -Value ([pscustomobject]@{
            SchemaVersion = 1
            StartedAtUtc = $startedAt
            EndedAtUtc = Get-UtcTimestamp
            Device = $deviceSerial
            ModuleId = $ModuleId
            Git = $gitInfo
            Parameters = [pscustomobject]@{ Variants = $Variant }
            Status = $status
            Error = if ($runError) { $runError | Out-String } else { $null }
        })
    }
}

if ($runError) {
    throw $runError
}
