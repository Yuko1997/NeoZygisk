$ErrorActionPreference = "Stop"

$script:PerfDevice = $null

function Set-PerfDevice {
    param([string]$Device)

    if ($Device) {
        $script:PerfDevice = $Device
    } else {
        $devices = @(
            & adb devices 2>&1 |
                ForEach-Object { $_.ToString() } |
                Where-Object { $_ -match '^(\S+)\s+device$' } |
                ForEach-Object { $matches[1] }
        )
        if ($devices.Count -ne 1) {
            throw "expected exactly one adb device, found $($devices.Count); pass -Device"
        }
        $script:PerfDevice = $devices[0]
    }

    $state = (& adb -s $script:PerfDevice get-state 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $state -ne "device") {
        throw "device $script:PerfDevice is not available: $state"
    }
    return $script:PerfDevice
}

function Get-PerfDevice {
    if (-not $script:PerfDevice) {
        throw "device is not initialized"
    }
    return $script:PerfDevice
}

function Invoke-AdbResult {
    param(
        [Parameter(Mandatory)][string[]]$Arguments
    )

    $output = @(
        & adb -s (Get-PerfDevice) @Arguments 2>&1 |
            ForEach-Object { $_.ToString() }
    )
    return [pscustomobject]@{
        ExitCode = $LASTEXITCODE
        Output = $output
    }
}

function Invoke-Adb {
    param(
        [Parameter(Mandatory)][string[]]$Arguments,
        [switch]$AllowFailure
    )

    $result = Invoke-AdbResult -Arguments $Arguments
    if ($result.ExitCode -ne 0 -and -not $AllowFailure) {
        throw "adb $($Arguments -join ' ') failed ($($result.ExitCode)):`n$($result.Output -join "`n")"
    }
    return $result.Output
}

function Invoke-AdbSuResult {
    param(
        [Parameter(Mandatory)][string]$Command
    )

    $quoted = "'" + $Command.Replace("'", "'\''") + "'"
    return Invoke-AdbResult -Arguments @("shell", "su -c $quoted")
}

function Invoke-AdbSu {
    param(
        [Parameter(Mandatory)][string]$Command,
        [switch]$AllowFailure
    )

    $result = Invoke-AdbSuResult -Command $Command
    if ($result.ExitCode -ne 0 -and -not $AllowFailure) {
        throw "adb su command failed ($($result.ExitCode)): $Command`n$($result.Output -join "`n")"
    }
    return $result.Output
}

function Wait-Until {
    param(
        [Parameter(Mandatory)][scriptblock]$Condition,
        [Parameter(Mandatory)][int]$TimeoutSeconds,
        [int]$PollMilliseconds = 250,
        [Parameter(Mandatory)][string]$Description
    )

    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    while ($watch.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        try {
            $value = & $Condition
            if ($value) {
                return $value
            }
        } catch {
            $null = $_
        }
        Start-Sleep -Milliseconds $PollMilliseconds
    }
    throw "timed out after $TimeoutSeconds s waiting for $Description"
}

function Get-DeviceProp {
    param([Parameter(Mandatory)][string]$Name)
    return ((Invoke-Adb -Arguments @("shell", "getprop", $Name) -AllowFailure) -join "`n").Trim()
}

function Get-TracerShell {
    param([string]$ModuleId = "zygisksu")
    return 'tracer=/data/adb/modules/{0}/bin/zygisk-ptrace64; [ -x "$tracer" ] || tracer=/data/adb/modules/{0}/bin/zygisk-ptrace32; ' -f $ModuleId
}

function Get-ModulePath {
    param([string]$ModuleId = "zygisksu")
    return "/data/adb/modules/$ModuleId"
}

function Get-RawStatus {
    param([string]$ModuleId = "zygisksu")
    $command = (Get-TracerShell -ModuleId $ModuleId) + '"$tracer" status --raw'
    return Invoke-AdbSu -Command $command -AllowFailure
}

function Get-KernelStatus {
    param([string]$ModuleId = "zygisksu")
    $command = (Get-TracerShell -ModuleId $ModuleId) + '"$tracer" kernel-status'
    return Invoke-AdbSu -Command $command -AllowFailure
}

function Test-KernelPing {
    param([string]$ModuleId = "zygisksu")
    $command = (Get-TracerShell -ModuleId $ModuleId) + '"$tracer" kernel-ping'
    $result = Invoke-AdbSuResult -Command $command
    return [pscustomobject]@{
        Ok = $result.ExitCode -eq 0
        ExitCode = $result.ExitCode
        Output = $result.Output
    }
}

function ConvertFrom-KeyValueText {
    param([string[]]$Lines)

    $values = [ordered]@{}
    foreach ($line in $Lines) {
        if ($line -match '^\s*([A-Za-z0-9_.-]+)\s*:\s*(.*?)\s*$') {
            $values[$matches[1]] = $matches[2]
        }
    }
    return $values
}

function ConvertFrom-SectionedStatus {
    param([string[]]$Lines)

    $sections = [ordered]@{}
    $current = $null
    foreach ($line in $Lines) {
        if ($line -match '^([A-Za-z0-9_.-]+):\s*$') {
            $current = $matches[1]
            $sections[$current] = [ordered]@{}
            continue
        }
        if ($current -and $line -match '^\s*([A-Za-z0-9_.-]+)\s*=\s*(.*?)\s*$') {
            $sections[$current][$matches[1]] = $matches[2]
        }
    }
    return $sections
}

function Get-SectionValue {
    param(
        [Parameter(Mandatory)]$Sections,
        [Parameter(Mandatory)][string]$Section,
        [Parameter(Mandatory)][string]$Key,
        $Default = $null
    )

    if ($Sections.Contains($Section) -and $Sections[$Section].Contains($Key)) {
        return $Sections[$Section][$Key]
    }
    return $Default
}

function Get-StatusSummary {
    param([string[]]$Lines)

    $values = ConvertFrom-KeyValueText -Lines $Lines
    $zygoteKeys = @($values.Keys | Where-Object { $_ -match '^zygote(32|64)$' -and $values[$_] -match 'injected' })
    $daemonKeys = @($values.Keys | Where-Object { $_ -match '^daemon(32|64)$' -and $values[$_] -match 'running' })
    $monitor = if ($values.Contains("monitor")) { $values["monitor"] } else { "" }
    $ok = $monitor -match 'tracing' -and $zygoteKeys.Count -gt 0 -and $daemonKeys.Count -gt 0

    return [pscustomobject]@{
        Ok = $ok
        Monitor = $monitor
        Zygote = if ($zygoteKeys.Count -gt 0) { $zygoteKeys[0] } else { "" }
        Daemon = if ($daemonKeys.Count -gt 0) { $daemonKeys[0] } else { "" }
        ZygoteNext = if ($values.Contains("zygote_next")) { $values["zygote_next"] } else { "" }
        Values = $values
    }
}

function Get-Percentile {
    param(
        [Parameter(Mandatory)][double[]]$SortedValues,
        [Parameter(Mandatory)][double]$Percentile
    )

    if ($SortedValues.Count -eq 0) {
        return $null
    }
    if ($SortedValues.Count -eq 1) {
        return $SortedValues[0]
    }
    $rank = ($SortedValues.Count - 1) * $Percentile
    $lower = [int][math]::Floor($rank)
    $upper = [int][math]::Ceiling($rank)
    if ($lower -eq $upper) {
        return $SortedValues[$lower]
    }
    return $SortedValues[$lower] + ($SortedValues[$upper] - $SortedValues[$lower]) * ($rank - $lower)
}

function Get-ValueStats {
    param([double[]]$Values)

    $valid = @($Values | Where-Object { $null -ne $_ -and -not [double]::IsNaN($_) })
    if ($valid.Count -eq 0) {
        return [pscustomobject]@{
            Count = 0
            Min = $null
            P50 = $null
            P90 = $null
            P95 = $null
            P99 = $null
            Mean = $null
            Max = $null
        }
    }

    $sorted = @($valid | Sort-Object)
    $sum = ($sorted | Measure-Object -Sum).Sum
    return [pscustomobject]@{
        Count = $sorted.Count
        Min = $sorted[0]
        P50 = Get-Percentile -SortedValues $sorted -Percentile 0.50
        P90 = Get-Percentile -SortedValues $sorted -Percentile 0.90
        P95 = Get-Percentile -SortedValues $sorted -Percentile 0.95
        P99 = Get-Percentile -SortedValues $sorted -Percentile 0.99
        Mean = $sum / $sorted.Count
        Max = $sorted[$sorted.Count - 1]
    }
}

function Write-JsonFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)]$Value
    )

    $directory = Split-Path -Parent $Path
    if ($directory) {
        New-Item -ItemType Directory -Force -Path $directory | Out-Null
    }
    $json = $Value | ConvertTo-Json -Depth 40
    [System.IO.File]::WriteAllText($Path, $json + "`n", [System.Text.UTF8Encoding]::new($false))
}

function Read-JsonFile {
    param([Parameter(Mandatory)][string]$Path)
    return Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
}

function Save-TextFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [AllowEmptyCollection()][string[]]$Lines = @()
    )

    $directory = Split-Path -Parent $Path
    if ($directory) {
        New-Item -ItemType Directory -Force -Path $directory | Out-Null
    }
    [System.IO.File]::WriteAllText($Path, (($Lines -join "`n") + "`n"), [System.Text.UTF8Encoding]::new($false))
}

function Get-UtcTimestamp {
    return (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
}

function Get-FileSha256 {
    param([Parameter(Mandatory)][string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function Get-RemoteFileSha256 {
    param([Parameter(Mandatory)][string]$Path)
    $output = Invoke-AdbSu -Command "sha256sum '$Path' 2>/dev/null" -AllowFailure
    if ($output -match '^([0-9a-fA-F]{64})\s') {
        return $matches[1].ToUpperInvariant()
    }
    return $null
}

function Get-PackageUid {
    param([Parameter(Mandatory)][string]$Package)

    $output = Invoke-Adb -Arguments @("shell", "cmd", "package", "list", "packages", "-U", $Package) -AllowFailure
    if (($output -join "`n") -match 'uid:(\d+)') {
        return [int]$matches[1]
    }
    $output = Invoke-AdbSu -Command "dumpsys package '$Package' 2>/dev/null | grep -m1 'appId='" -AllowFailure
    if (($output -join "`n") -match 'appId=(\d+)') {
        return [int]$matches[1]
    }
    return $null
}

function Resolve-LauncherComponent {
    param([Parameter(Mandatory)][string]$Package)

    $output = Invoke-Adb -Arguments @(
        "shell", "cmd", "package", "resolve-activity", "--brief",
        "-a", "android.intent.action.MAIN",
        "-c", "android.intent.category.LAUNCHER",
        $Package
    ) -AllowFailure
    $component = @($output | Where-Object { $_ -match '^[^/\s]+/[^\s]+$' } | Select-Object -Last 1)
    if ($component.Count -eq 0) {
        return $null
    }
    return $component[0]
}

function Get-AppVersion {
    param([Parameter(Mandatory)][string]$Package)

    $output = Invoke-AdbSu -Command "dumpsys package '$Package' 2>/dev/null | grep -m1 'versionName='" -AllowFailure
    if ($output -match 'versionName=(\S+)') {
        return $matches[1]
    }
    return ""
}

function Get-BatteryState {
    $lines = Invoke-Adb -Arguments @("shell", "dumpsys", "battery") -AllowFailure
    $state = [ordered]@{ Level = $null; UsbPowered = $null; AcPowered = $null; Status = $null }
    foreach ($line in $lines) {
        if ($line -match 'level:\s*(\d+)') { $state.Level = [int]$matches[1] }
        if ($line -match 'USB powered:\s*(true|false)') { $state.UsbPowered = $matches[1] -eq 'true' }
        if ($line -match 'AC powered:\s*(true|false)') { $state.AcPowered = $matches[1] -eq 'true' }
        if ($line -match 'status:\s*(\d+)') { $state.Status = [int]$matches[1] }
    }
    return [pscustomobject]$state
}

function Get-ThermalState {
    $lines = Invoke-Adb -Arguments @("shell", "dumpsys", "thermalservice") -AllowFailure
    $status = $null
    $temperatures = @()
    foreach ($line in $lines) {
        if ($line -match 'Thermal Status:\s*(\d+)') {
            $status = [int]$matches[1]
        }
        if ($line -match 'Temperature\{mValue=([0-9.]+),\s*mType=(\d+),\s*mName=([^,]+)') {
            $temperatures += [pscustomobject]@{
                Value = [double]$matches[1]
                Type = [int]$matches[2]
                Name = $matches[3].Trim()
            }
        }
    }
    $cpu = @($temperatures | Where-Object { $_.Type -eq 0 } | ForEach-Object { $_.Value })
    return [pscustomobject]@{
        Status = $status
        MaxCpuTemperature = if ($cpu.Count -gt 0) { ($cpu | Measure-Object -Maximum).Maximum } else { $null }
        Temperatures = $temperatures
    }
}

function Get-ScreenState {
    $power = Invoke-Adb -Arguments @("shell", "dumpsys", "power") -AllowFailure
    $policy = Invoke-Adb -Arguments @("shell", "dumpsys", "window", "policy") -AllowFailure
    $awake = @($power | Where-Object { $_ -match 'mWakefulness=Awake' }).Count -gt 0
    $unlocked = @($policy | Where-Object { $_ -match '^\s*showing=false\s*$' }).Count -gt 0
    return [pscustomobject]@{ Awake = $awake; Unlocked = $unlocked }
}

function Get-SystemUptimeSeconds {
    $output = Invoke-Adb -Arguments @("shell", "cat", "/proc/uptime") -AllowFailure
    if (($output -join " ") -match '^\s*([0-9.]+)') {
        return [double]$matches[1]
    }
    return $null
}

function Read-CpuStat {
    $output = Invoke-Adb -Arguments @("shell", "head", "-1", "/proc/stat") -AllowFailure
    $line = ($output -join " ").Trim()
    if ($line -notmatch '^cpu\s+(.+)$') {
        throw "cannot read /proc/stat: $line"
    }
    $values = @($matches[1].Split(' ', [System.StringSplitOptions]::RemoveEmptyEntries) | ForEach-Object { [double]$_ })
    $total = ($values | Measure-Object -Sum).Sum
    $idle = $values[3] + $values[4]
    return [pscustomobject]@{ Total = $total; Idle = $idle }
}

function Get-CpuBusySample {
    param([int]$Milliseconds = 1000)

    $before = Read-CpuStat
    Start-Sleep -Milliseconds $Milliseconds
    $after = Read-CpuStat
    $totalDelta = $after.Total - $before.Total
    $idleDelta = $after.Idle - $before.Idle
    $busy = if ($totalDelta -gt 0) { (1 - ($idleDelta / $totalDelta)) * 100 } else { 0 }
    return [pscustomobject]@{
        BusyPercent = [math]::Round($busy, 2)
        TotalDelta = $totalDelta
        IdleDelta = $idleDelta
        Milliseconds = $Milliseconds
    }
}

function Get-LoadAverage {
    $output = Invoke-Adb -Arguments @("shell", "cat", "/proc/loadavg") -AllowFailure
    $line = ($output -join " ").Trim()
    if ($line -match '^([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s+(\d+)/(\d+)') {
        return [pscustomobject]@{
            Load1 = [double]$matches[1]
            Load5 = [double]$matches[2]
            Load15 = [double]$matches[3]
            Running = [int]$matches[4]
            Total = [int]$matches[5]
            Raw = $line
        }
    }
    return [pscustomobject]@{ Raw = $line; Load1 = $null; Load5 = $null; Load15 = $null; Running = $null; Total = $null }
}

function Get-TopProcessLines {
    param([int]$Count = 5)

    $output = Invoke-Adb -Arguments @("shell", "top", "-b", "-n", "1", "-m", "$($Count + 2)") -AllowFailure
    return @($output | Where-Object { $_ -match '^\s*\d+\s+\S+\s+\d+' } | Select-Object -First $Count)
}

function Get-HeavyProcessLines {
    $output = Invoke-Adb -Arguments @("shell", "ps", "-A", "-o", "PID,NAME") -AllowFailure
    return @($output | Where-Object { $_ -match 'dex2oat|dexopt|odrefresh|bg-dexopt' })
}

function Get-AnimationSettings {
    $result = [ordered]@{}
    foreach ($name in "window_animation_scale", "transition_animation_scale", "animator_duration_scale") {
        $value = (Invoke-Adb -Arguments @("shell", "settings", "get", "global", $name) -AllowFailure) -join ""
        $result[$name] = $value.Trim()
    }
    return $result
}

function Set-AnimationSettings {
    param([System.Collections.IDictionary]$Values)

    foreach ($name in $Values.Keys) {
        $value = $Values[$name]
        if (-not $value -or $value -eq "null") { $value = "1" }
        Invoke-Adb -Arguments @("shell", "settings", "put", "global", $name, $value) -AllowFailure | Out-Null
    }
}

function Stop-AppPackages {
    param([string[]]$Packages)

    if ($Packages.Count -eq 0) { return }
    $commands = @($Packages | ForEach-Object { "am force-stop $_" })
    Invoke-Adb -Arguments @("shell", ($commands -join "; ")) -AllowFailure | Out-Null
}

function Get-DisplaySize {
    $output = Invoke-Adb -Arguments @("shell", "wm", "size") -AllowFailure
    foreach ($line in $output) {
        if ($line -match '(\d+)x(\d+)') {
            return [pscustomobject]@{ Width = [int]$matches[1]; Height = [int]$matches[2] }
        }
    }
    return [pscustomobject]@{ Width = 1080; Height = 2400 }
}

function Ensure-DeviceReadyForBenchmark {
    $screen = Get-ScreenState
    if (-not $screen.Awake) {
        Invoke-Adb -Arguments @("shell", "input", "keyevent", "KEYCODE_WAKEUP") -AllowFailure | Out-Null
        Start-Sleep -Seconds 1
    }
    if (-not $screen.Unlocked) {
        Invoke-Adb -Arguments @("shell", "wm", "dismiss-keyguard") -AllowFailure | Out-Null
        $display = Get-DisplaySize
        $x = [int]($display.Width / 2)
        $fromY = [int]($display.Height * 0.80)
        $toY = [int]($display.Height * 0.25)
        Invoke-Adb -Arguments @("shell", "input", "swipe", "$x", "$fromY", "$x", "$toY", "300") -AllowFailure | Out-Null
        Invoke-Adb -Arguments @("shell", "input", "keyevent", "82") -AllowFailure | Out-Null
        Start-Sleep -Seconds 2
    }
    $screen = Get-ScreenState
    if (-not $screen.Unlocked) {
        Write-Output "请手动解锁设备；脚本会等待解锁后继续（最多 600 s）..."
        $screen = Wait-Until -TimeoutSeconds 600 -PollMilliseconds 2000 -Description "manual unlock" -Condition {
            $current = Get-ScreenState
            if ($current.Unlocked) { return $current }
        }
    }
    if (-not $screen.Awake -or -not $screen.Unlocked) {
        throw "device must be awake and unlocked before the benchmark"
    }
}

function Set-StayAwake {
    param([bool]$Enabled, [string]$OriginalValue)

    if ($Enabled) {
        Invoke-Adb -Arguments @("shell", "svc", "power", "stayon", "true") -AllowFailure | Out-Null
    } else {
        if ($OriginalValue) {
            Invoke-Adb -Arguments @("shell", "settings", "put", "global", "stay_on_while_plugged_in", $OriginalValue) -AllowFailure | Out-Null
        } else {
            Invoke-Adb -Arguments @("shell", "svc", "power", "stayon", "false") -AllowFailure | Out-Null
        }
    }
}

function Get-StayAwakeSetting {
    $output = Invoke-Adb -Arguments @("shell", "settings", "get", "global", "stay_on_while_plugged_in") -AllowFailure
    $value = ($output -join "").Trim()
    if ($value -eq 'null') { return $null }
    return $value
}

function ConvertFrom-ProcessCounters {
    param([string[]]$Lines)

    $samples = @{}
    foreach ($line in $Lines) {
        if ($line -notmatch '^(\d+) \(.*\) (\S .+)$') { continue }
        $processId = [int]$Matches[1]
        $fields = $Matches[2] -split '\s+'
        if ($fields.Count -lt 20) { continue }
        $samples[$processId] = [pscustomobject]@{
            UserTicks = [long]$fields[11]
            SystemTicks = [long]$fields[12]
            Threads = [int]$fields[17]
            StartTicks = [long]$fields[19]
        }
    }
    return $samples
}

function Read-ProcessCounters {
    param([int[]]$ProcessIds)

    $paths = @($ProcessIds | ForEach-Object { "/proc/$_/stat" })
    $lines = @(Invoke-Adb -Arguments (@("shell", "cat", "/proc/uptime") + $paths) -AllowFailure)
    if (!$lines.Count -or $lines[0] -notmatch '^(\d+\.\d+) ') { throw "Missing device uptime" }
    return [pscustomobject]@{
        Uptime = [double]$Matches[1]
        Samples = ConvertFrom-ProcessCounters -Lines $lines
    }
}

function Read-ProcessMemory {
    param([int]$ProcessId)

    $status = @(Invoke-Adb -Arguments @("shell", "cat", "/proc/$ProcessId/status") -AllowFailure)
    $rssKb = $null
    foreach ($line in $status) {
        if ($line -match '^VmRSS:\s*(\d+)\s*kB') { $rssKb = [int]$matches[1] }
    }
    $fdOutput = @(Invoke-Adb -Arguments @("shell", "ls", "/proc/$ProcessId/fd") -AllowFailure)
    $fdCount = @($fdOutput | Where-Object { $_ -match '^\d+$' }).Count

    $rollup = @(Invoke-Adb -Arguments @("shell", "cat", "/proc/$ProcessId/smaps_rollup") -AllowFailure)
    $pssKb = $null
    foreach ($line in $rollup) {
        if ($line -match '^Pss:\s*(\d+)\s*kB') { $pssKb = [int]$matches[1] }
    }

    return [pscustomobject]@{
        Pid = $ProcessId
        RssKb = $rssKb
        PssKb = $pssKb
        FdCount = $fdCount
    }
}

function Get-ZygiskProcessIds {
    $output = Invoke-Adb -Arguments @("shell", "ps", "-A", "-o", "PID,PPID,NAME") -AllowFailure
    $result = [ordered]@{ Monitor = @(); Daemon = @(); Companions = @() }
    foreach ($line in $output) {
        if ($line -match '^\s*(\d+)\s+(\d+)\s+(\S+)\s*$') {
            $pid = [int]$matches[1]
            $name = $matches[3]
            if ($name -eq 'zygisk-ptrace64' -or $name -eq 'zygisk-ptrace32') {
                $result.Monitor += $pid
            } elseif ($name -eq 'zygiskd64' -or $name -eq 'zygiskd32' -or $name -eq 'zygiskd') {
                $result.Daemon += $pid
            } elseif ($name -match '^zygiskd(64|32)?-.+') {
                $result.Companions += $pid
            }
        }
    }
    return [pscustomobject]$result
}

function Get-DeviceEnvironment {
    param(
        [string]$ModuleId = "zygisksu",
        [string[]]$BenchmarkPackages = @()
    )

    $props = [ordered]@{}
    foreach ($name in @(
        "ro.product.manufacturer", "ro.product.brand", "ro.product.model", "ro.product.device",
        "ro.product.name", "ro.product.board", "ro.product.cpu.abi", "ro.product.cpu.abilist",
        "ro.build.fingerprint", "ro.build.display.id", "ro.build.version.release",
        "ro.build.version.sdk", "ro.build.version.security_patch", "ro.build.date.utc",
        "ro.build.type", "ro.build.tags", "ro.boot.verifiedbootstate", "ro.kernel.version",
        "ro.debuggable", "ro.secure"
    )) {
        $props[$name] = Get-DeviceProp -Name $name
    }

    $cpuInfo = Invoke-Adb -Arguments @("shell", "cat", "/proc/cpuinfo") -AllowFailure
    $cpuModel = @($cpuInfo | Where-Object { $_ -match '^(Hardware|model name)\s*:' } | Select-Object -First 1)
    $memInfo = Invoke-Adb -Arguments @("shell", "cat", "/proc/meminfo") -AllowFailure
    $memTotal = $null
    foreach ($line in $memInfo) {
        if ($line -match '^MemTotal:\s*(\d+)\s*kB') { $memTotal = [int]$matches[1] }
    }
    $wmSize = Invoke-Adb -Arguments @("shell", "wm", "size") -AllowFailure
    $wmDensity = Invoke-Adb -Arguments @("shell", "wm", "density") -AllowFailure

    $moduleProp = Invoke-AdbSu -Command "cat '/data/adb/modules/$ModuleId/module.prop' 2>/dev/null" -AllowFailure
    $moduleVersion = (@($moduleProp | Where-Object { $_ -match '^version=' } | Select-Object -First 1) -join "") -replace '^version=', ''
    $moduleVersionCode = (@($moduleProp | Where-Object { $_ -match '^versionCode=' } | Select-Object -First 1) -join "") -replace '^versionCode=', ''

    $ksudVersion = (Invoke-AdbSu -Command "ksud --version 2>/dev/null" -AllowFailure) -join "`n"
    $rootPaths = [ordered]@{
        KernelSU = (Invoke-Adb -Arguments @("shell", "[ -e /data/adb/ksud ] && echo yes || echo no") -AllowFailure) -join ""
        APatch = (Invoke-Adb -Arguments @("shell", "[ -e /data/adb/apd ] && echo yes || echo no") -AllowFailure) -join ""
        Magisk = (Invoke-Adb -Arguments @("shell", "[ -e /data/adb/magisk ] && echo yes || echo no") -AllowFailure) -join ""
    }

    $selinux = (Invoke-Adb -Arguments @("shell", "getenforce") -AllowFailure) -join ""
    $bootId = (Invoke-Adb -Arguments @("shell", "cat", "/proc/sys/kernel/random/boot_id") -AllowFailure) -join ""
    $kernelRelease = (Invoke-Adb -Arguments @("shell", "uname", "-r") -AllowFailure) -join ""
    $kernelVersion = (Invoke-Adb -Arguments @("shell", "uname", "-a") -AllowFailure) -join ""
    $clockTicks = (Invoke-Adb -Arguments @("shell", "getconf", "CLK_TCK") -AllowFailure) -join ""

    $koPath = "/data/adb/modules/$ModuleId/kernel/neozygisk_kernel.ko"
    $koSha256 = Get-RemoteFileSha256 -Path $koPath
    if (-not $koSha256) {
        $koSha256 = Get-RemoteFileSha256 -Path "/data/adb/modules/$ModuleId/kernel/arm64/neozygisk_kernel.ko"
    }
    $config = Invoke-AdbSu -Command "cat '/data/adb/modules/$ModuleId/kernel-modules.conf' 2>/dev/null" -AllowFailure
    $apps = @()
    foreach ($package in $BenchmarkPackages) {
        $apps += [pscustomobject]@{
            Package = $package
            VersionName = Get-AppVersion -Package $package
            Uid = Get-PackageUid -Package $package
        }
    }

    return [pscustomobject]@{
        CollectedAtUtc = Get-UtcTimestamp
        Serial = Get-PerfDevice
        Props = [pscustomobject]$props
        CpuModel = ($cpuModel -join "").Trim()
        MemTotalKb = $memTotal
        WmSize = ($wmSize -join "").Trim()
        WmDensity = ($wmDensity -join "").Trim()
        ModuleId = $ModuleId
        ModuleVersion = $moduleVersion
        ModuleVersionCode = $moduleVersionCode
        KsudVersion = $ksudVersion
        RootPaths = [pscustomobject]$rootPaths
        Selinux = $selinux
        BootId = $bootId
        KernelRelease = $kernelRelease
        KernelVersion = $kernelVersion
        ClockTicks = if ($clockTicks -match '^\d+$') { [int]$clockTicks } else { 100 }
        KoSha256 = $koSha256
        KernelModulesConfig = $config
        Battery = Get-BatteryState
        Thermal = Get-ThermalState
        Screen = Get-ScreenState
        Apps = $apps
    }
}

Export-ModuleMember -Function *
