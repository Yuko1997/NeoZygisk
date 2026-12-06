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
    # `adb shell` joins its arguments with spaces and the remote shell reparses the
    # result, so the command has to travel as one POSIX-quoted word. Passing it as
    # separate PowerShell arguments silently truncated `su -c` to the first word.
    $quoted = "'" + $Command.Replace("'", "'\''") + "'"
    $output = & adb @adbArgs shell "su -c $quoted" 2>&1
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

$scan = @"
for abi in 32 64; do
  case `$abi in
    64) lib=/data/adb/modules/$ModuleId/lib64/libzygisk.so ;;
    32) lib=/data/adb/modules/$ModuleId/lib/libzygisk.so ;;
  esac
  installed=no
  [ -f "`$lib" ] && installed=yes
  echo "LIB|`$abi|`$installed"
done
ps -A -o PID,PPID,NAME,COMM 2>/dev/null | while read pid ppid name comm; do
  case "`$name" in
    zygote|zygote64) ;;
    *) continue ;;
  esac
  case "`$comm" in
    app_process32|app_process64) ;;
    *) continue ;;
  esac
  cmdline=`$(tr '\000' ' ' < "/proc/`$pid/cmdline" 2>/dev/null)
  case "`$cmdline" in
    zygote*|*/zygote*|*" --zygote "*|*" --zygote") ;;
    *) continue ;;
  esac
  status=`$(cat "/proc/`$pid/status" 2>/dev/null) || continue
  tracer=`$(printf '%s\n' "`$status" | awk '/^TracerPid:/{print `$2}')
  parent=`$(readlink "/proc/`$ppid/exe" 2>/dev/null)
  mapped=no
  grep -q libzygisk "/proc/`$pid/maps" 2>/dev/null && mapped=yes
  echo "ZYG|`$pid|`$ppid|/system/bin/`$comm|`$parent|`$tracer|`$mapped|`$cmdline"
done
"@

$remoteScan = "/data/local/tmp/neozygisk-zygote-scan-$PID.sh"
$localScan = Join-Path ([System.IO.Path]::GetTempPath()) "neozygisk-zygote-scan-$PID.sh"
try {
    # Push the scan instead of embedding it in `su -c`: an argument list this long is
    # unreliable through adb's argument joining, and the loop is much cheaper when it
    # does not fork a shell for every process in /proc.
    [System.IO.File]::WriteAllText($localScan, $scan.Replace("`r`n", "`n"))
    & adb @adbArgs push $localScan $remoteScan | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "failed to push the zygote scan to $remoteScan"
    }
    & adb @adbArgs shell chmod 755 $remoteScan
    if ($LASTEXITCODE -ne 0) {
        throw "failed to make $remoteScan executable"
    }
    $scanOutput = Invoke-AdbSu "/system/bin/sh $remoteScan"
} finally {
    & adb @adbArgs shell rm -f $remoteScan 2>&1 | Out-Null
    Remove-Item -LiteralPath $localScan -Force -ErrorAction SilentlyContinue
}

$libInstalled = @{}
$zygoteRows = @()
foreach ($line in $scanOutput) {
    if ($line -like "LIB|*") {
        $parts = $line.Split("|", 3)
        $libInstalled[$parts[1]] = $parts[2] -eq "yes"
    } elseif ($line -like "ZYG|*") {
        $zygoteRows += $line
    }
}
if (-not $zygoteRows) {
    throw "no zygote process matched the ps name/comm identity"
}
if (-not ($libInstalled.Values -contains $true)) {
    throw "module $ModuleId has no zygisk library for any ABI"
}

$stubFound = $false
$checked = 0
foreach ($row in $zygoteRows) {
    $parts = $row.Split("|", 8)
    $zygotePid, $ppid, $exe, $parentExe, $zygoteTracer, $mapped = $parts[1..6]
    $isStub = $parentExe -match "stub_zygote"
    $abi = if ($exe -match "app_process64$") { "64" } else { "32" }
    if ($isStub) {
        $stubFound = $true
    } elseif ([int]$ppid -ne 1) {
        # A zygote child is forked with the parent's argv and thread name, so it can be
        # observed for a moment as "zygote" under the real zygote before it renames
        # itself. It is not an independent zygote identity and must not fail the check.
        Write-Warning "skipping transient zygote fork $zygotePid under parent $ppid ($parentExe)"
        continue
    }
    if ($zygoteTracer -ne "0") {
        throw "zygote $zygotePid is still traced: $row"
    }
    if ($libInstalled[$abi]) {
        if ($mapped -ne "yes") {
            throw "zygote $zygotePid ($abi-bit) does not have libzygisk mapped: $row"
        }
        $checked++
    } elseif ($mapped -eq "yes") {
        Write-Warning "zygote $zygotePid has libzygisk mapped, but the module has no $abi-bit library"
    }
    Write-Output ("zygote pid={0} ppid={1} abi={2} exe={3} parent={4} stub={5} mapped={6}" -f `
        $zygotePid, $ppid, $abi, $exe, $parentExe, $isStub, $mapped)
}
if ($checked -eq 0) {
    throw "no zygote exists for an ABI that $ModuleId ships a library for"
}

if ($RequireStub -and -not $stubFound) {
    throw "no zygote with a stub_zygote parent was found"
}

Write-Output "PASS: cold-boot zygote identity and steady-state trace checks ($checked injected)"
