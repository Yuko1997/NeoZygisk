param(
    [string]$Device = "",
    [string]$ModuleId = "zygisksu",
    [switch]$RequireStub
)

$ErrorActionPreference = "Stop"

if ($ModuleId -notmatch '^[A-Za-z0-9._-]+$') {
    throw "Invalid module id: $ModuleId"
}

$adbArgs = @()
if ($Device) {
    $adbArgs += @("-s", $Device)
}

function Invoke-AdbSu([string]$Command) {
    $output = & adb @adbArgs shell su -c $Command 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "adb command failed: $Command`n$output"
    }
    return @($output)
}

$statusCommand = "tracer=/data/adb/modules/$ModuleId/bin/zygisk-ptrace64; " +
    "[ -x `$tracer ] || tracer=/data/adb/modules/$ModuleId/bin/zygisk-ptrace32; " +
    "`$tracer status --raw"
$status = (Invoke-AdbSu $statusCommand) -join "`n"

$initStatus = (Invoke-AdbSu "cat /proc/1/status") -join "`n"
$tracerMatch = [regex]::Match($initStatus, "(?m)^TracerPid:\s*(\d+)\s*$")
if (-not $tracerMatch.Success -or [int]$tracerMatch.Groups[1].Value -ne 0) {
    throw "init is still traced:`n$initStatus"
}

if ($status -notmatch "(?m)^\s*zygote(?:32|64):\s+.*injected") {
    throw "no injected zygote in status:`n$status"
}
if ($status -notmatch "(?m)^\s*daemon(?:32|64):\s+.*running") {
    throw "no running zygiskd in status:`n$status"
}

$scan = @'
for path in /proc/[0-9]*; do
  pid=${path##*/}
  exe=$(readlink "$path/exe" 2>/dev/null) || continue
  case "$exe" in
    /system/bin/app_process32|/system/bin/app_process64) ;;
    *) continue ;;
  esac
  comm=$(cat "$path/comm" 2>/dev/null) || continue
  [ "$comm" = main ] || continue
  cmdline=$(tr '\000' ' ' < "$path/cmdline" 2>/dev/null) || continue
  case "$cmdline" in
    zygote*|*/zygote*|*" --zygote "*|*" --zygote") ;;
    *) continue ;;
  esac
  ppid=$(awk '/^PPid:/{print $2}' "$path/status")
  parent_exe=$(readlink "/proc/$ppid/exe" 2>/dev/null)
  tracer=$(awk '/^TracerPid:/{print $2}' "$path/status")
  mapped=no
  grep -q libzygisk "$path/maps" 2>/dev/null && mapped=yes
  echo "ZYG|$pid|$ppid|$exe|$parent_exe|$tracer|$mapped|$cmdline"
done
'@

$zygoteRows = (Invoke-AdbSu $scan) | Where-Object { $_ -like "ZYG|*" }
if (-not $zygoteRows) {
    throw "no zygote process matched the executable/comm/cmdline identity"
}

$stubFound = $false
foreach ($row in $zygoteRows) {
    $parts = $row.Split("|", 8)
    $zygotePid, $ppid, $exe, $parentExe, $zygoteTracer, $mapped = $parts[1..6]
    $isStub = $parentExe -match "stub_zygote"
    if ($isStub) {
        $stubFound = $true
    } elseif ([int]$ppid -ne 1) {
        throw "normal zygote $zygotePid has unexpected parent $ppid ($parentExe)"
    }
    if ($zygoteTracer -ne "0") {
        throw "zygote $zygotePid is still traced: $row"
    }
    if ($mapped -ne "yes") {
        throw "zygote $zygotePid does not have libzygisk mapped: $row"
    }
    Write-Output ("zygote pid={0} ppid={1} exe={2} parent={3} stub={4}" -f `
        $zygotePid, $ppid, $exe, $parentExe, $isStub)
}

if ($RequireStub -and -not $stubFound) {
    throw "no zygote with a stub_zygote parent was found"
}

Write-Output "PASS: cold-boot zygote identity and steady-state trace checks"
