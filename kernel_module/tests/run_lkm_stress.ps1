param(
  [string]$KoPath = "/data/adb/modules/zygisksu/kernel/neozygisk_kernel.ko",
  [string]$TargetPath = "/data/system_de/neozygisk",
  [int]$Rounds = 3,
  [int]$StressSeconds = 4,
  [string]$ClangPath = ""
)

$ErrorActionPreference = "Stop"

function Resolve-NdkClang {
  param([string]$Explicit)
  if ($Explicit -and (Test-Path -LiteralPath $Explicit -PathType Leaf)) {
    return $Explicit
  }
  $sdkRoot = $env:ANDROID_SDK_ROOT
  if (-not $sdkRoot) { $sdkRoot = $env:ANDROID_HOME }
  if (-not $sdkRoot) { $sdkRoot = Join-Path $env:LOCALAPPDATA "Android\Sdk" }
  $ndkDir = Join-Path $sdkRoot "ndk"
  if (Test-Path -LiteralPath $ndkDir -PathType Container) {
    $latest = Get-ChildItem -LiteralPath $ndkDir -Directory | Sort-Object Name -Descending | Select-Object -First 1
    if ($latest) {
      $cand = Join-Path $latest.FullName "toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android31-clang.cmd"
      if (Test-Path -LiteralPath $cand -PathType Leaf) {
        return $cand
      }
    }
  }
  throw "aarch64-linux-android31-clang.cmd not found; pass -ClangPath explicitly"
}

$clang = Resolve-NdkClang -Explicit $ClangPath
$probeSrc = Join-Path $PSScriptRoot "lkm_stress_probe.c"
$probeBin = Join-Path $env:TEMP "nz_lkm_stress_probe"
$deviceScript = Join-Path $env:TEMP "nz_run_lkm_stress.sh"

& $clang -O2 -Wall -Wextra -Werror -pthread $probeSrc -o $probeBin
if ($LASTEXITCODE -ne 0) { throw "Failed to compile lkm_stress_probe.c" }

adb push $probeBin /data/local/tmp/nz_lkm_stress_probe | Out-Null
if ($LASTEXITCODE -ne 0) { throw "adb push probe failed" }

$sh = @"
#!/system/bin/sh
set -e
cleanup_mod() {
  rmmod neozygisk_kernel 2>/dev/null || true
}
trap cleanup_mod EXIT
chmod 755 /data/local/tmp/nz_lkm_stress_probe

echo "=== EDGE TEST (insmod -> verify-edge -> rmmod) ==="
insmod "$KoPath" hide_module=0 path_hide=1 min_uid=0
/data/local/tmp/nz_lkm_stress_probe --verify-edge "$TargetPath"
time rmmod neozygisk_kernel
sleep 2

i=1
while [ "\$i" -le $Rounds ]; do
  echo "=== ROUND \$i INSMOD ==="
  insmod "$KoPath" hide_module=0 path_hide=1 min_uid=0
  /data/local/tmp/nz_lkm_stress_probe --stress $StressSeconds "$TargetPath" &
  STRESS_PID=\$!
  sleep 1
  echo "=== ROUND \$i HOT_RMMOD ==="
  time rmmod neozygisk_kernel
  wait \$STRESS_PID
  echo "=== ROUND \$i DONE ==="
  i=\$((i + 1))
done

echo "=== POST_STRESS_WAIT ==="
sleep 5
/data/local/tmp/nz_lkm_stress_probe --stress 2 "$TargetPath"
echo "=== DMESG_CHECK ==="
BAD_LOG=\$(dmesg | grep -iE "BUG:|Oops|Unable to handle kernel|hung_task" | tail -n 30 || true)
if [ -n "\$BAD_LOG" ]; then
  echo "\$BAD_LOG"
  exit 1
fi
echo "dmesg clean (no BUG/Oops/hung_task)"
"@ -replace "`r`n", "`n"

[System.IO.File]::WriteAllText($deviceScript, $sh)
adb push $deviceScript /data/local/tmp/nz_run_lkm_stress.sh | Out-Null
if ($LASTEXITCODE -ne 0) { throw "adb push script failed" }

try {
  adb shell "su -c 'sh /data/local/tmp/nz_run_lkm_stress.sh'"
  if ($LASTEXITCODE -ne 0) { throw "Device LKM stress test failed" }
} finally {
  adb shell "su -c 'rm -f /data/local/tmp/nz_run_lkm_stress.sh /data/local/tmp/nz_lkm_stress_probe'" | Out-Null
  Remove-Item -Force -ErrorAction SilentlyContinue $probeBin, $deviceScript
}
