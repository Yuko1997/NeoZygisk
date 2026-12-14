#!/system/bin/sh

DEBUG=@DEBUG@
case "$0" in
  */*) MODDIR=${0%/*} ;;
  *) MODDIR=. ;;
esac

# Debug builds capture every Android log buffer from the earliest module stage.
# Keep a bounded set of rotated files so an unattended boot cannot fill storage.
if [ "$DEBUG" = true ]; then
  DEBUG_LOG_DIR=/data/local/tmp/neozygisk-debug-logs
  DEBUG_LOG_PID="$DEBUG_LOG_DIR/logcat.pid"
  mkdir -p "$DEBUG_LOG_DIR"

  if [ -f "$DEBUG_LOG_PID" ]; then
    old_logcat_pid="$(cat "$DEBUG_LOG_PID" 2>/dev/null)"
    if [ -n "$old_logcat_pid" ] && [ -r "/proc/$old_logcat_pid/cmdline" ] &&
      tr '\000' ' ' <"/proc/$old_logcat_pid/cmdline" | grep -q logcat; then
      kill "$old_logcat_pid" 2>/dev/null
    fi
  fi

  rm -f "$DEBUG_LOG_DIR"/neozygisk-full.log* "$DEBUG_LOG_PID"
  chmod 0755 "$DEBUG_LOG_DIR"
  nohup logcat -b all -v threadtime -f "$DEBUG_LOG_DIR/neozygisk-full.log" \
    -r 16384 -n 8 >/dev/null 2>&1 &
  echo $! >"$DEBUG_LOG_PID"
  (sleep 1; chmod 0664 "$DEBUG_LOG_DIR"/neozygisk-full.log* "$DEBUG_LOG_PID" 2>/dev/null) &
  log -p i -t NeoZygisk "started full debug log capture in $DEBUG_LOG_DIR"
fi

# Kernel modules are optional: a kernel that rejects them must not block the boot. The
# lifecycle source is loaded before the tracer starts the monitor so the monitor can open
# /proc/soc_info/cpu during its first initialization.
kernel_setting() {
  key=$1
  fallback=$2
  value=
  if [ -f "$MODDIR/kernel-modules.conf" ]; then
    value=$(sed -n "s/^[[:space:]]*$key[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p" \
      "$MODDIR/kernel-modules.conf" | tail -n 1)
  fi
  [ -n "$value" ] || value=$fallback
  echo "$value"
}

kernel_text_setting() {
  key=$1
  fallback=$2
  value=
  if [ -f "$MODDIR/kernel-modules.conf" ]; then
    value=$(sed -n "s/^[[:space:]]*$key[[:space:]]*=[[:space:]]*\([A-Za-z0-9_-]\{1,16\}\).*/\1/p" \
      "$MODDIR/kernel-modules.conf" | tail -n 1)
  fi
  [ -n "$value" ] || value=$fallback
  echo "$value"
}

load_kernel_module() {
  name=$1
  path=$2
  shift 2
  if [ ! -f "$path" ]; then
    log -p w -t NeoZygisk "kernel module $name is not packaged"
    return 0
  fi
  if error=$(insmod "$path" "$@" 2>&1); then
    log -p i -t NeoZygisk "loaded kernel module $name"
  else
    log -p w -t NeoZygisk "could not load kernel module $name: $error"
  fi
}

kernel_module_loaded() {
  [ -r /proc/soc_info/revision ] ||
    [ -r /proc/soc_info/cpu ] ||
    [ -r /proc/soc_info/cores ] ||
    [ -r /proc/soc_info/chip_id ] ||
    [ -r /proc/soc_info/mem_info ] ||
    [ -r /proc/soc_info/io_stat ] ||
    grep -q '^neozygisk_kernel ' /proc/modules 2>/dev/null
}

lifecycle=$(kernel_setting lifecycle 1)
path_hide=$(kernel_setting path_hide 0)
path_hide_min_uid=$(kernel_setting path_hide_min_uid 10000)
mnt_guard=$(kernel_setting mnt_guard 1)
vma_hide=$(kernel_setting vma_hide 1)
fd_hide=$(kernel_setting fd_hide 1)
hide_module=$(kernel_setting hide_module 0)
respect_app_profile=$(kernel_setting respect_app_profile 1)
root_manager=$(kernel_text_setting root_manager auto)

case "$root_manager" in
  ksu|KSU)
    root_manager=KSU
    ;;
  magisk|Magisk)
    root_manager=magisk
    ;;
  apatch|APatch)
    root_manager=APatch
    ;;
  *)
    root_manager=
    ;;
esac

# Resolve the common `auto` value from the running manager.  The mount guard
# needs to know that KernelSU owns the per-app unmount policy, so a missing
# policy symbol disables kernel-side unmounting instead of falling back to the
# old "unmount every namespace" behavior.
if [ -z "$root_manager" ]; then
  if [ "$KSU" = "true" ] || [ -e /data/adb/ksud ]; then
    root_manager=KSU
  elif [ "$APATCH" = "true" ] || [ -e /data/adb/apd ]; then
    root_manager=APatch
  elif [ -e /data/adb/magisk ]; then
    root_manager=magisk
  fi
fi

if [ "$lifecycle" = "1" ] || [ "$path_hide" = "1" ] || [ "$mnt_guard" = "1" ] || [ "$vma_hide" = "1" ] || [ "$fd_hide" = "1" ]; then
  if kernel_module_loaded; then
    log -p i -t NeoZygisk "kernel module is already loaded; skipping insmod"
  else
    load_kernel_module neozygisk_kernel "$MODDIR/kernel/neozygisk_kernel.ko" \
      lifecycle="$lifecycle" path_hide="$path_hide" min_uid="$path_hide_min_uid" \
      mnt_guard="$mnt_guard" vma_hide="$vma_hide" fd_hide="$fd_hide" \
      hide_module="$hide_module" \
      root_manager="$root_manager" respect_app_profile="$respect_app_profile"
  fi
else
  log -p i -t NeoZygisk "all kernel features are disabled"
fi

# A shim: the rules live in the tracer, which a manager cannot call directly because it
# invokes boot stages by file name. One tracer is installed, for the ABI it injects.
TRACER=$MODDIR/bin/zygisk-ptrace64
[ -f "$TRACER" ] || TRACER=$MODDIR/bin/zygisk-ptrace32
exec "$TRACER" stage post-fs-data
