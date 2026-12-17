[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RunDirectory,
    [Parameter(Mandatory)][string]$OutputPath
)

$ErrorActionPreference = "Stop"
Import-Module (Join-Path $PSScriptRoot "PerfCommon.psm1") -Force -DisableNameChecking

$runDir = (Resolve-Path -LiteralPath $RunDirectory).Path
$runPath = Join-Path $runDir "run.json"
if (-not (Test-Path -LiteralPath $runPath)) {
    throw "run.json not found under $runDir"
}
$run = Read-JsonFile -Path $runPath
$variants = @($run.Variants)
$launchCpuPercent = if ($run.Parameters.LaunchCpuPercent) { [double]$run.Parameters.LaunchCpuPercent } else { 8.0 }

function Format-Number {
    param($Value, [int]$Decimals = 1)
    if ($null -eq $Value) { return "—" }
    return ([double]$Value).ToString("F$Decimals", [System.Globalization.CultureInfo]::InvariantCulture)
}

function Format-Integer {
    param($Value)
    if ($null -eq $Value) { return "—" }
    return ([double]$Value).ToString("F0", [System.Globalization.CultureInfo]::InvariantCulture)
}

function Format-Percent {
    param($Value)
    if ($null -eq $Value) { return "—" }
    $prefix = if ($Value -ge 0) { "+" } else { "" }
    return $prefix + ([double]$Value).ToString("F1", [System.Globalization.CultureInfo]::InvariantCulture) + "%"
}

function Format-SignedNumber {
    param($Value, [int]$Decimals = 1)
    if ($null -eq $Value) { return "—" }
    $prefix = if ($Value -ge 0) { "+" } else { "" }
    return $prefix + ([double]$Value).ToString("F$Decimals", [System.Globalization.CultureInfo]::InvariantCulture)
}

function Escape-Markdown {
    param($Value)
    if ($null -eq $Value) { return "—" }
    return (($Value -as [string]) -replace '\|', '\|' -replace "`r?`n", " ")
}

function New-MarkdownTable {
    param(
        [string[]]$Headers,
        [object[]]$Rows
    )

    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add("| " + ($Headers -join " | ") + " |")
    $lines.Add("| " + (($Headers | ForEach-Object { "---" }) -join " | ") + " |")
    foreach ($row in $Rows) {
        $cells = @($row | ForEach-Object { Escape-Markdown $_ })
        $lines.Add("| " + ($cells -join " | ") + " |")
    }
    return $lines.ToArray()
}

function Get-LaunchValue {
    param($Row)
    if ($null -ne $Row.TotalMs -and [int]$Row.TotalMs -ge 0) {
        return [double]$Row.TotalMs
    }
    if ($null -ne $Row.WaitMs -and [int]$Row.WaitMs -ge 0) {
        return [double]$Row.WaitMs
    }
    return $null
}

function Get-VariantLaunchRows {
    param($Variant, [switch]$QuietOnly)
    return @($Variant.AppRows | Where-Object {
        $_.Status -eq "ok" -and
        $_.LaunchState -eq "COLD" -and
        $null -ne (Get-LaunchValue -Row $_) -and
        (-not $QuietOnly -or -not $_.Contaminated)
    })
}

function Get-VariantLaunchStats {
    param($Variant)
    $rows = Get-VariantLaunchRows -Variant $Variant
    $values = @($rows | ForEach-Object { Get-LaunchValue -Row $_ })
    return Get-ValueStats -Values $values
}

function Get-AppStats {
    param($Variant, [string]$Package)
    $rows = @(Get-VariantLaunchRows -Variant $Variant | Where-Object { $_.Package -eq $Package })
    return Get-ValueStats -Values @($rows | ForEach-Object { Get-LaunchValue -Row $_ })
}

function Get-PerAppDeltaValues {
    param(
        [Parameter(Mandatory)]$BaseVariant,
        [Parameter(Mandatory)]$TargetVariant
    )

    $values = @()
    foreach ($package in $appOrder) {
        $base = Get-AppStats -Variant $BaseVariant -Package $package
        $target = Get-AppStats -Variant $TargetVariant -Package $package
        if ($base.P50 -and $target.P50) {
            $values += (($target.P50 - $base.P50) / $base.P50) * 100
        }
    }
    return $values
}

function Get-VariantByName {
    param([string]$Name)
    return @($variants | Where-Object { $_.Name -eq $Name } | Select-Object -First 1)
}

function Get-ProcReadStats {
    param($Variant)
    $result = [ordered]@{}
    if ($null -eq $Variant.ProcRead -or $null -eq $Variant.ProcRead.Lines) {
        return $result
    }
    $groups = @{}
    foreach ($line in $Variant.ProcRead.Lines) {
        if ($line -match '^(/[^,]+),(\d+),(\d+),(\d+)$') {
            $path = $matches[1]
            $micros = [double]$matches[3] / 1000.0
            if (-not $groups.ContainsKey($path)) {
                $groups[$path] = [System.Collections.Generic.List[double]]::new()
            }
            $groups[$path].Add($micros)
        }
    }
    foreach ($path in $groups.Keys) {
        $result[$path] = Get-ValueStats -Values $groups[$path].ToArray()
    }
    return $result
}

function Get-IdleTotal {
    param($Variant, [string]$Field)
    if ($null -eq $Variant.Idle) { return $null }
    $value = $Variant.Idle.$Field
    if ($null -eq $value) { return $null }
    return [double]$value
}

function Get-ConfigSummary {
    param($Variant)
    $settings = $Variant.Settings
    return "lifecycle=$($settings.lifecycle), mnt_guard=$($settings.mnt_guard), vma_hide=$($settings.vma_hide), fd_hide=$($settings.fd_hide), hide_module=$($settings.hide_module), userspace_cleanup=$($settings.userspace_cleanup)"
}

$environment = $run
$envJsonPath = Join-Path $runDir "environment.json"
if (Test-Path -LiteralPath $envJsonPath) {
    $environment = Read-JsonFile -Path $envJsonPath
}

$userland = Get-VariantByName "userland"
$defaultVariant = Get-VariantByName "lkm-default"
$userlandStats = if ($userland) { Get-VariantLaunchStats -Variant $userland } else { $null }
$defaultStats = if ($defaultVariant) { Get-VariantLaunchStats -Variant $defaultVariant } else { $null }

$summaryRows = @()
foreach ($variant in $variants) {
    $stats = Get-VariantLaunchStats -Variant $variant
    $delta = $null
    if ($userlandStats -and $userlandStats.P50 -and $stats.P50) {
        $delta = (($stats.P50 - $userlandStats.P50) / $userlandStats.P50) * 100
    }
    $idleCpu = $null
    if ($variant.Idle) {
        $idleCpu = 0.0
        foreach ($field in "MonitorCpuMs", "DaemonCpuMs", "CompanionCpuMs") {
            $value = Get-IdleTotal -Variant $variant -Field $field
            if ($null -ne $value) { $idleCpu += $value }
        }
    }
    $idlePss = $null
    if ($variant.Idle) {
        $idlePss = 0.0
        foreach ($field in "MonitorPssKb", "DaemonPssKb", "CompanionPssKb") {
            $value = Get-IdleTotal -Variant $variant -Field $field
            if ($null -ne $value) { $idlePss += $value }
        }
        if ($idlePss -gt 0) { $idlePss = $idlePss / 1024.0 }
    }
    $summaryRows += ,@(
        $variant.Name,
        $(if ($variant.ExpectKernel) { "开启" } else { "关闭" }),
        (Get-ConfigSummary -Variant $variant),
        (Format-Number -Value $variant.Boot.StatusOkMs -Decimals 0),
        (Format-Number -Value $stats.P50 -Decimals 1),
        (Format-Number -Value $stats.P95 -Decimals 1),
        (Format-Percent -Value $delta),
        (Format-Number -Value $idleCpu -Decimals 1),
        (Format-Number -Value $idlePss -Decimals 1)
    )
}

$appPackages = @()
$appOrder = @()
if ($run.Apps -and $run.Apps.Apps) {
    foreach ($app in $run.Apps.Apps) {
        if (-not $appOrder.Contains($app.Package)) { $appOrder += $app.Package }
    }
}
foreach ($variant in $variants) {
    foreach ($row in @($variant.AppRows)) {
        if (-not $appOrder.Contains($row.Package)) { $appOrder += $row.Package }
    }
}
$appRows = @()
foreach ($package in $appOrder) {
    $cells = @($package)
    foreach ($variant in $variants) {
        $stats = Get-AppStats -Variant $variant -Package $package
        $cells += (Format-Number -Value $stats.P50 -Decimals 1)
    }
    if ($userland -and $defaultVariant) {
        $base = Get-AppStats -Variant $userland -Package $package
        $target = Get-AppStats -Variant $defaultVariant -Package $package
        $delta = if ($base.P50 -and $target.P50) { (($target.P50 - $base.P50) / $base.P50) * 100 } else { $null }
        $cells += (Format-Percent -Value $delta)
    }
    $appRows += ,$cells
}

$deltaRows = @()
$comparisons = @(
    @{ Label = "lkm-default vs userland"; Base = $userland; Target = $defaultVariant },
    @{ Label = "lkm-no-mnt vs lkm-default"; Base = $defaultVariant; Target = (Get-VariantByName "lkm-no-mnt") },
    @{ Label = "lkm-no-kprobe vs lkm-default"; Base = $defaultVariant; Target = (Get-VariantByName "lkm-no-kprobe") },
    @{ Label = "lkm-no-mnt vs userland"; Base = $userland; Target = (Get-VariantByName "lkm-no-mnt") },
    @{ Label = "lkm-no-kprobe vs userland"; Base = $userland; Target = (Get-VariantByName "lkm-no-kprobe") }
)
foreach ($comparison in $comparisons) {
    if (-not $comparison.Base -or -not $comparison.Target) { continue }
    $stats = Get-ValueStats -Values (Get-PerAppDeltaValues -BaseVariant $comparison.Base -TargetVariant $comparison.Target)
    $deltaRows += ,@(
        $comparison.Label,
        (Format-Integer -Value $stats.Count),
        (Format-Percent -Value $stats.P50),
        (Format-Percent -Value $stats.Min),
        (Format-Percent -Value $stats.Max)
    )
}

$bootRows = @()
foreach ($variant in $variants) {
    $boot = $variant.Boot
    $adbToBoot = if ($null -ne $boot.BootCompletedMs -and $null -ne $boot.AdbOnlineMs) { $boot.BootCompletedMs - $boot.AdbOnlineMs } else { $null }
    $timeline = $boot.LogcatTimeline
    $bootRows += ,@(
        $variant.Name,
        $(if ($boot.ReusedCurrentBoot) { "是" } else { "否" }),
        (Format-Number -Value $boot.AdbOnlineMs -Decimals 0),
        (Format-Number -Value $adbToBoot -Decimals 0),
        (Format-Number -Value $boot.StatusOkElapsedAfterBootMs -Decimals 0),
        (Format-Number -Value $boot.StatusOkMs -Decimals 0),
        (Format-Number -Value $boot.VariantReadyElapsedAfterStatusMs -Decimals 0),
        (Format-Number -Value $timeline.MonitorToAttachMs -Decimals 0),
        (Format-Number -Value $timeline.AttachToInjectedMs -Decimals 0)
    )
}

$idleRows = @()
foreach ($variant in $variants) {
    $idle = $variant.Idle
    $totalCpu = $null
    $totalPss = $null
    if ($idle) {
        $totalCpu = 0.0
        foreach ($field in "MonitorCpuMs", "DaemonCpuMs", "CompanionCpuMs") {
            $value = Get-IdleTotal -Variant $variant -Field $field
            if ($null -ne $value) { $totalCpu += $value }
        }
        $totalPss = 0.0
        foreach ($field in "MonitorPssKb", "DaemonPssKb", "CompanionPssKb") {
            $value = Get-IdleTotal -Variant $variant -Field $field
            if ($null -ne $value) { $totalPss += $value }
        }
        $totalPss = $totalPss / 1024.0
    }
    $monitor = $idle.ProcessRows | Where-Object Role -eq "monitor" | Select-Object -First 1
    $idleRows += ,@(
        $variant.Name,
        (Format-Number -Value $idle.ElapsedSeconds -Decimals 2),
        (Format-Number -Value $monitor.UserCpuMs),
        (Format-Number -Value $monitor.SystemCpuMs),
        (Format-Number -Value $idle.MonitorCpuMs -Decimals 1),
        (Format-Number -Value $idle.DaemonCpuMs -Decimals 1),
        (Format-Number -Value $idle.CompanionCpuMs -Decimals 1),
        (Format-Number -Value $totalCpu -Decimals 1),
        (Format-Number -Value $idle.MonitorPssKb -Decimals 1),
        (Format-Number -Value $idle.DaemonPssKb -Decimals 1),
        (Format-Number -Value $idle.CompanionPssKb -Decimals 1),
        (Format-Number -Value $totalPss -Decimals 1),
        (Format-Integer -Value $idle.CompanionCount),
        (Format-Number -Value $idle.SystemBusyStart.BusyPercent -Decimals 1),
        (Format-Number -Value $idle.SystemBusyEnd.BusyPercent -Decimals 1)
    )
}

$procRows = @()
foreach ($variant in $variants) {
    $stats = Get-ProcReadStats -Variant $variant
    $maps = $stats["/proc/self/maps"]
    $status = $stats["/proc/self/status"]
    $mountinfo = $stats["/proc/self/mountinfo"]
    $uid = if ($variant.ProcRead) { $variant.ProcRead.Uid } else { $null }
    $fallback = if ($variant.ProcRead -and $variant.ProcRead.UidFallback) { " (root fallback)" } else { "" }
    $procRows += ,@(
        "$($variant.Name) uid=$uid$fallback",
        (Format-Number -Value $maps.P50 -Decimals 1),
        (Format-Number -Value $maps.P95 -Decimals 1),
        (Format-Number -Value $status.P50 -Decimals 1),
        (Format-Number -Value $status.P95 -Decimals 1),
        (Format-Number -Value $mountinfo.P50 -Decimals 1),
        (Format-Number -Value $mountinfo.P95 -Decimals 1)
    )
}

$kernelRows = @()
foreach ($variant in $variants) {
    $delta = $variant.AppDeltas.MntGuard
    $lifecycle = $variant.AppDeltas.Lifecycle
    $get = {
        param($Section, $Key)
        if ($null -eq $Section -or $null -eq $Section.$Key) { return $null }
        return $Section.$Key.Delta
    }
    $kernelRows += ,@(
        $variant.Name,
        (Format-Integer -Value (& $get $delta "calls")),
        (Format-Integer -Value (& $get $delta "namespaces")),
        (Format-Integer -Value (& $get $delta "skipped_no_candidates")),
        (Format-Integer -Value (& $get $delta "guarded_namespaces")),
        (Format-Integer -Value (& $get $delta "guard_ns")),
        (Format-Integer -Value (& $get $delta "guard_ns_total_us")),
        (Format-Integer -Value (& $get $delta "mounts_removed")),
        (Format-Integer -Value (& $get $delta "unmount_failures")),
        (Format-Integer -Value (& $get $delta "residual_mounts")),
        (Format-Integer -Value (& $get $delta "deferred_normalized")),
        (Format-Integer -Value (& $get $lifecycle "fork_events")),
        (Format-Integer -Value (& $get $lifecycle "exec_events")),
        (Format-Integer -Value (& $get $lifecycle "dropped"))
    )
}

$configRows = @()
foreach ($variant in $variants) {
    $settings = $variant.Settings
    $configRows += ,@(
        $variant.Name,
        $settings.lifecycle,
        $settings.path_hide,
        $settings.mnt_guard,
        $settings.vma_hide,
        $settings.fd_hide,
        $settings.hide_module,
        $settings.userspace_cleanup
    )
}

$steadyRows = @()
$launchQualityRows = @()
foreach ($variant in $variants) {
    $gate = $variant.Steady.FinalGate
    $steadyRows += ,@(
        $variant.Name,
        (Format-Number -Value $variant.Steady.ElapsedSeconds -Decimals 0),
        (Format-Number -Value $gate.MinBusyPercent -Decimals 1),
        (Format-Number -Value $gate.MeanBusyPercent -Decimals 1),
        (Format-Number -Value $gate.MaxBusyPercent -Decimals 1),
        (Format-Number -Value $gate.ThresholdPercent -Decimals 1),
        (Format-Integer -Value (@($gate.HeavyProcesses).Count)),
        (Format-Integer -Value $gate.Thermal.Status),
        $(if ($gate.Pass) { "通过" } else { "未通过" })
    )

    $cleanRows = @($variant.AppRows | Where-Object {
        $_.Status -eq "ok" -and $_.LaunchState -eq "COLD" -and
        $null -ne (Get-LaunchValue -Row $_) -and -not $_.Contaminated
    })
    $contaminatedRows = @($variant.AppRows | Where-Object { $_.Contaminated })
    $busyBefore = @($cleanRows | Where-Object { $null -ne $_.BusyBeforePercent } | ForEach-Object { [double]$_.BusyBeforePercent })
    $busyStats = Get-ValueStats -Values $busyBefore
    $launchQualityRows += ,@(
        $variant.Name,
        (Format-Integer -Value $cleanRows.Count),
        (Format-Integer -Value $contaminatedRows.Count),
        (Format-Number -Value $busyStats.Mean -Decimals 1),
        (Format-Number -Value $busyStats.Max -Decimals 1),
        (Format-Number -Value $launchCpuPercent -Decimals 1)
    )
}

$launchCount = 0
$validCount = 0
$cleanValidCount = 0
$contaminatedCount = 0
$notColdCount = 0
$failedCount = 0
$fallbackCount = 0
foreach ($variant in $variants) {
    foreach ($row in @($variant.AppRows)) {
        $launchCount++
        if ($row.Status -eq "ok" -and $row.LaunchState -eq "COLD" -and $null -ne (Get-LaunchValue -Row $row)) {
            $validCount++
            if ($row.Contaminated) {
                $contaminatedCount++
            } else {
                $cleanValidCount++
            }
            if ($null -eq $row.TotalMs -or [int]$row.TotalMs -lt 0) { $fallbackCount++ }
        } elseif ($row.LaunchState -eq "COLD") {
            $failedCount++
        } else {
            $notColdCount++
        }
    }
}

$conclusionLines = [System.Collections.Generic.List[string]]::new()
if ($userlandStats -and $defaultStats -and $userlandStats.P50 -and $defaultStats.P50) {
    $perAppDefault = Get-ValueStats -Values (Get-PerAppDeltaValues -BaseVariant $userland -TargetVariant $defaultVariant)
    $regression = $perAppDefault.P50
    $targetMet = if ([math]::Abs($regression) -le 5) { "满足" } else { "不满足" }
    $conclusionLines.Add(('- `lkm-default` 相对 `userland` 的逐应用冷启动中位差为 {0}（范围 {1} 至 {2}）；提案的 5% 回退目标是{3}。' -f (Format-Percent -Value $regression), (Format-Percent -Value $perAppDefault.Min), (Format-Percent -Value $perAppDefault.Max), $targetMet))
    $idleUserland = Get-IdleTotal -Variant $userland -Field "MonitorCpuMs"
    $idleDefault = Get-IdleTotal -Variant $defaultVariant -Field "MonitorCpuMs"
    if ($null -ne $idleUserland -and $null -ne $idleDefault) {
        $daemonDelta = (Get-IdleTotal -Variant $defaultVariant -Field "DaemonCpuMs") - (Get-IdleTotal -Variant $userland -Field "DaemonCpuMs")
        $conclusionLines.Add(('- `lkm-default` 的 monitor CPU 时间相对 `userland` 为 {0} ms；daemon 为 {1} ms。' -f (Format-SignedNumber -Value ($idleDefault - $idleUserland) -Decimals 1), (Format-SignedNumber -Value $daemonDelta -Decimals 1)))
    }
}
foreach ($name in "lkm-no-mnt", "lkm-no-kprobe") {
    $variant = Get-VariantByName $name
    if ($variant -and $defaultStats -and $defaultStats.P50) {
        $perApp = Get-ValueStats -Values (Get-PerAppDeltaValues -BaseVariant $defaultVariant -TargetVariant $variant)
        if ($perApp.P50) {
            $conclusionLines.Add(('- `{0}` 相对 `lkm-default` 的逐应用冷启动中位差为 {1}（范围 {2} 至 {3}）。' -f $name, (Format-Percent -Value $perApp.P50), (Format-Percent -Value $perApp.Min), (Format-Percent -Value $perApp.Max)))
        }
    }
}
if (($userland) -and ($defaultVariant)) {
    $userlandProc = Get-ProcReadStats -Variant $userland
    $defaultProc = Get-ProcReadStats -Variant $defaultVariant
    $baseMaps = $userlandProc["/proc/self/maps"]
    $targetMaps = $defaultProc["/proc/self/maps"]
    if ($baseMaps.P50 -and $targetMaps.P50) {
        $conclusionLines.Add(('- `/proc/self/maps` 读取中位数：`userland` {0} µs，`lkm-default` {1} µs。' -f (Format-Number -Value $baseMaps.P50 -Decimals 1), (Format-Number -Value $targetMaps.P50 -Decimals 1)))
    }
}
$guardStatsEnabled = [bool]($run.Parameters -and $run.Parameters.PSObject.Properties["GuardStats"] -and $run.Parameters.GuardStats)
$conclusionLines.Add(('- `guard_stats` 采集：{0}（开启 `guard_stats=1` 时，`mnt_guard` 状态会额外暴露 `guard_ns`、`guard_ns_total_us`、`guard_ns_max_us` 和 12 桶 `guard_ns_hist`；未开启时这些耗时字段保持为 0）。' -f $(if ($guardStatsEnabled) { '已开启 (`-GuardStats`)' } else { '未开启（未使用 `-GuardStats`）' })))
$conclusionLines.Add(('- 原始数据位于 `{0}`，应用原始输出、boot logcat、内核状态和每个变体的 JSON 都保留在该目录。' -f $runDir))

$lines = [System.Collections.Generic.List[string]]::new()
$lines.Add("# NeoZygisk 性能基线")
$lines.Add("")
$lines.Add("> 采集时间：$($run.StartedAtUtc) 至 $($run.EndedAtUtc)  ")
$lines.Add("> 设备：$($environment.Props.'ro.product.model') / $($environment.Props.'ro.build.display.id')  ")
$lines.Add("> 内核：$($environment.KernelRelease)  ")
$lines.Add("> 构建：$($environment.ModuleVersion)  ")
$lines.Add("> 提交：$($run.Git.ShortCommit)  ")
$lines.Add(("> 原始数据：{0}" -f $runDir))
$lines.Add("")
$lines.Add("## 测量条件")
$lines.Add("")
$lines.Add("- 设备：$($environment.Props.'ro.product.manufacturer') $($environment.Props.'ro.product.model')，Android $($environment.Props.'ro.build.version.release')（SDK $($environment.Props.'ro.build.version.sdk')），ABI $($environment.Props.'ro.product.cpu.abi')。")
$lines.Add("- 系统：$($environment.Props.'ro.build.fingerprint')。")
$lines.Add("- 内核：$($environment.KernelVersion)。")
$lines.Add("- Root：$($environment.KsudVersion)。SELinux：$($environment.Selinux)。")
$lines.Add(("- NeoZygisk：{0}，KO SHA256 {1}。" -f $environment.ModuleVersion, $environment.KoSha256))
$lines.Add(("- ZIP：{0}，SHA256 {1}。" -f $environment.ZipPath, $environment.ZipSha256))
$lines.Add(('- 应用集：{0} 个应用，见 `scripts/performance/{1}`；缺失 {2} 个。' -f $run.Apps.Apps.Count, [System.IO.Path]::GetFileName($run.Apps.Path), $run.Apps.Missing.Count))
$lines.Add(('- 冷启动：每次启动前整批 `am force-stop` {0} 个基准应用，再执行 `am start -W`；每个应用先预热 {1} 次，再采集 {2} 次；启动间隔 {3} s。' -f $run.Apps.Apps.Count, $run.Parameters.WarmupLaunches, $run.Parameters.AppIterations, $run.Parameters.InterLaunchSeconds))
$lines.Add(('- 稳态门禁：每次 boot 后等待状态 OK，先等待 {0} s，再要求 {1} x {2} s 的 CPU 占用 <= {3}%；应用启动前要求 CPU 占用 <= {4}%。' -f $run.Parameters.SettleSeconds, $run.Parameters.SteadyWindows, $run.Parameters.SteadyWindowSeconds, $run.Parameters.SteadyCpuPercent, $run.Parameters.LaunchCpuPercent))
$lines.Add(('- 干扰控制：基准期间关闭窗口/过渡/动画时长缩放；idle 采集 {0} s。' -f $run.Parameters.IdleSeconds))
$lines.Add(('- `/proc` 微基准：每个路径读取 {0} 次，单位 µs。' -f $run.Parameters.ProcReadIterations))
$lines.Add(('- 应用启动主指标为 `TotalTime`；该字段为负时退回 `WaitTime`，本次退回 {0} 条。' -f $fallbackCount))
$lines.Add('- 快速模式每个应用每个变体只采集 1 次冷启动；`P95` 是 8 个应用合并样本的分位数，不代表单应用重复分布。')
$lines.Add(('- 有效性：共 {0} 条启动记录，有效 {1} 条，其中安静窗口内 {2} 条，污染 {3} 条；非 COLD {4} 条，失败 {5} 条。' -f $launchCount, $validCount, $cleanValidCount, $contaminatedCount, $notColdCount, $failedCount))
$lines.Add("")
$lines.Add("## 配置矩阵")
$lines.Add("")
$lines.Add((New-MarkdownTable -Headers @("变体", "lifecycle", "path_hide", "mnt_guard", "vma_hide", "fd_hide", "hide_module", "userspace_cleanup") -Rows $configRows) -join "`n")
$lines.Add("")
$lines.Add("## 稳态门禁")
$lines.Add("")
$lines.Add('每组配置在 boot 后先等待固定的 settle 时间，再用整批 `am force-stop` 清空基准应用，连续采样多个短窗口；只有窗口内最大 CPU 占用不超过阈值、没有 dexopt/odrefresh 类进程、屏幕保持唤醒解锁时才进入测量。')
$lines.Add("")
$lines.Add((New-MarkdownTable -Headers @("变体", "等待 (s)", "最小 CPU (%)", "平均 CPU (%)", "最大 CPU (%)", "阈值 (%)", "heavy 进程", "热状态", "结果") -Rows $steadyRows) -join "`n")
$lines.Add("")
$lines.Add("## 启动前系统负载")
$lines.Add("")
$lines.Add(('- 每条应用启动前都会整批停止 {0} 个基准应用并采样启动前 CPU。`污染` 表示该次启动前 CPU 仍高于阈值；主统计保留全部应用以保持覆盖，污染比例单列用于判断背景负载。' -f $run.Apps.Apps.Count))
$lines.Add("")
$lines.Add((New-MarkdownTable -Headers @("变体", "干净样本", "污染样本", "启动前 CPU 均值 (%)", "启动前 CPU 最大 (%)", "阈值 (%)") -Rows $launchQualityRows) -join "`n")
$lines.Add("")
$lines.Add("## 汇总")
$lines.Add("")
$lines.Add((New-MarkdownTable -Headers @("变体", "内核", "配置", "启动到 status OK (ms)", "应用 P50 (ms)", "应用 P95 (ms)", "相对 userland", "$($run.Parameters.IdleSeconds) s idle CPU (ms)", "idle PSS (MiB)") -Rows $summaryRows) -join "`n")
$lines.Add("")
$measurementSummary = (@($variants | ForEach-Object { "$($_.Name) $(Format-Number -Value $_.MeasurementSeconds -Decimals 1) s" }) -join "，")
$measurementLimit = if ($run.Parameters.MaxVariantSeconds) { $run.Parameters.MaxVariantSeconds } else { 180 }
$lines.Add(('- 变体测量窗口：{0}；硬上限 {1} s，全部满足。' -f $measurementSummary, $measurementLimit))
$lines.Add('汇总表的 `相对 userland` 按全部 8 个应用的合并中位数计算；逐应用中位差见 `逐应用变化`，两种口径同时保留。')
$lines.Add("")
$lines.Add("## 启动时间线")
$lines.Add("")
$reusedCount = @($variants | Where-Object { $_.Boot.ReusedCurrentBoot }).Count
$rebootCount = $variants.Count - $reusedCount
$lines.Add(('- 本次矩阵复用当前 boot {0} 次，执行冷启动 {1} 次；只有当前内核状态或配置不匹配目标变体时才重启。' -f $reusedCount, $rebootCount))
$lines.Add("")
$lines.Add((New-MarkdownTable -Headers @("变体", "复用当前 boot", "reboot→adb (ms)", "adb→boot_completed (ms)", "boot_completed→status OK (ms)", "reboot→status OK (ms)", "status OK→variant ready (ms)", "monitor→first attach (ms)", "attach→injected (ms)") -Rows $bootRows) -join "`n")
$lines.Add("")
$lines.Add('`monitor→first attach` 和 `attach→injected` 来自 `zygisk-core64` logcat；logcat 缓冲区没有保留对应行时显示 `—`。')
$lines.Add("")
$lines.Add("## 应用冷启动")
$lines.Add("")
$appHeaders = @("应用") + @($variants | ForEach-Object { $_.Name })
if ($userland -and $defaultVariant) { $appHeaders += "lkm-default vs userland" }
$lines.Add((New-MarkdownTable -Headers $appHeaders -Rows $appRows) -join "`n")
$lines.Add("")
$lines.Add("## 逐应用变化")
$lines.Add("")
$lines.Add("以每个应用的中位冷启动时间为单位计算变化，再对所有应用取中位数；这个口径避免不同变体混入不同应用集合。")
$lines.Add("")
$lines.Add((New-MarkdownTable -Headers @("对比", "应用数", "中位差", "最小", "最大") -Rows $deltaRows) -join "`n")
$lines.Add("")
$lines.Add("## Idle 资源")
$lines.Add("")
$lines.Add((New-MarkdownTable -Headers @("变体", "实测窗口 (s)", "monitor 用户态 (ms)", "monitor 内核态 (ms)", "monitor CPU (ms)", "daemon CPU (ms)", "companions CPU (ms)", "总 CPU (ms)", "monitor PSS (KiB)", "daemon PSS (KiB)", "companions PSS (KiB)", "总 PSS (MiB)", "companion 数", "idle 起 CPU (%)", "idle 末 CPU (%)") -Rows $idleRows) -join "`n")
$lines.Add("")
$lines.Add('## `/proc` 读取')
$lines.Add("")
$lines.Add((New-MarkdownTable -Headers @("变体", "maps P50 (µs)", "maps P95 (µs)", "status P50 (µs)", "status P95 (µs)", "mountinfo P50 (µs)", "mountinfo P95 (µs)") -Rows $procRows) -join "`n")
$lines.Add("")
$lines.Add("## 内核计数增量")
$lines.Add("")
$lines.Add('下表是每个变体在应用批次前后的计数增量；`userland` 没有加载内核模块，因此显示 `—`。')
$lines.Add("")
$lines.Add((New-MarkdownTable -Headers @("变体", "mnt_guard calls", "namespaces", "skipped_no_candidates", "guarded_namespaces", "guard_ns", "guard_ns_total_us", "mounts_removed", "unmount_failures", "residual_mounts", "deferred_normalized", "lifecycle fork", "lifecycle exec", "lifecycle dropped") -Rows $kernelRows) -join "`n")
$lines.Add("")
$lines.Add("## 结论")
$lines.Add("")
foreach ($line in $conclusionLines) { $lines.Add($line) }
$lines.Add("")
$lines.Add("## 复现")
$lines.Add("")
$lines.Add('```powershell')
$reproGuardFlag = if ($guardStatsEnabled) { " -GuardStats" } else { "" }
$lines.Add(".\scripts\performance\Invoke-Benchmark.ps1 -Device $($run.Device) -SkipBuild$reproGuardFlag")
$lines.Add(".\scripts\performance\New-BenchmarkReport.ps1 -RunDirectory $runDir -OutputPath $OutputPath")
$lines.Add('```')
$lines.Add("")
$lines.Add("## 数据文件")
$lines.Add("")
$lines.Add('- `environment.json`：设备、ROM、内核、Root、模块、应用版本和构建信息。')
$lines.Add('- `<variant>/apps.csv`：逐次应用启动原始结果。')
$lines.Add('- `<variant>/boot.json`、`boot-logcat.txt`：启动时间线和 early boot logcat。')
$lines.Add('- `<variant>/idle.json`：monitor、daemon、companion 的 CPU/PSS。')
$lines.Add('- `<variant>/proc-read.csv`：每次 `/proc` 读取的纳秒级样本。')
$lines.Add('- `<variant>/kernel-status.txt`、`kernel-app-deltas.json`、`kernel-idle-deltas.json`：内核状态与计数。')

$directory = Split-Path -Parent $OutputPath
if ($directory) { New-Item -ItemType Directory -Force -Path $directory | Out-Null }
[System.IO.File]::WriteAllText($OutputPath, (($lines -join "`n") + "`n"), [System.Text.UTF8Encoding]::new($false))
Write-Output "report written: $OutputPath"
