# shellcheck disable=SC2034
SKIPUNZIP=1

DEBUG=@DEBUG@
MIN_APATCH_VERSION=@MIN_APATCH_VERSION@
MIN_KSU_VERSION=@MIN_KSU_VERSION@
MIN_KSUD_VERSION=@MIN_KSUD_VERSION@
MIN_MAGISK_VERSION=@MIN_MAGISK_VERSION@
WORK_DIRECTORY=@WORK_DIRECTORY@

if [ "$BOOTMODE" ] && [ "$APATCH" ]; then
  ui_print "- Installing from APatch app"
  if ! [ "$APATCH_VER_CODE" ] || [ "$APATCH_VER_CODE" -lt "$MIN_APATCH_VERSION" ]; then
    ui_print "*********************************************************"
    ui_print "! APatch version is too old!"
    ui_print "! Please update APatch to latest version"
    abort    "*********************************************************"
  fi
  if command -v magisk >/dev/null 2>&1; then
    ui_print "*********************************************************"
    ui_print "! Multiple root implementation is NOT supported!"
    ui_print "! Please uninstall Magisk before installing NeoZygisk"
    abort    "*********************************************************"
  fi
elif [ "$BOOTMODE" ] && [ "$KSU" ]; then
  ui_print "- Installing from KernelSU app"
  ui_print "- KernelSU version: $KSU_KERNEL_VER_CODE (kernel) + $KSU_VER_CODE (ksud)"
  if ! [ "$KSU_KERNEL_VER_CODE" ] || [ "$KSU_KERNEL_VER_CODE" -lt "$MIN_KSU_VERSION" ]; then
    ui_print "*********************************************************"
    ui_print "! KernelSU version is too old!"
    ui_print "! Please update KernelSU to latest version"
    abort    "*********************************************************"
  fi
  if ! [ "$KSU_VER_CODE" ] || [ "$KSU_VER_CODE" -lt "$MIN_KSUD_VERSION" ]; then
    ui_print "*********************************************************"
    ui_print "! ksud version is too old!"
    ui_print "! Please update KernelSU Manager to latest version"
    abort    "*********************************************************"
  fi
  if command -v magisk >/dev/null 2>&1; then
    ui_print "*********************************************************"
    ui_print "! Multiple root implementation is NOT supported!"
    ui_print "! Please uninstall Magisk before installing NeoZygisk"
    abort    "*********************************************************"
  fi
elif [ "$BOOTMODE" ] && [ "$MAGISK_VER_CODE" ]; then
  ui_print "- Installing from Magisk app"
  if [ "$MAGISK_VER_CODE" -lt "$MIN_MAGISK_VERSION" ]; then
    ui_print "*********************************************************"
    ui_print "! Magisk version is too old!"
    ui_print "! Please update Magisk to latest version"
    abort    "*********************************************************"
  fi
else
  ui_print "*********************************************************"
  ui_print "! Install from recovery is not supported"
  ui_print "! Please install from APatch, KernelSU or Magisk app"
  abort    "*********************************************************"
fi

VERSION=$(grep_prop version "${TMPDIR}/module.prop")
ui_print "- Installing NeoZygisk $VERSION"

# check android
if [ "$API" -lt 26 ]; then
  ui_print "! Unsupported sdk: $API"
  abort "! Minimal supported sdk is 26 (Android 8.0)"
else
  ui_print "- Device sdk: $API"
fi

# check architecture
if [ "$ARCH" != "arm" ] && [ "$ARCH" != "arm64" ] && [ "$ARCH" != "x86" ] && [ "$ARCH" != "x64" ]; then
  abort "! Unsupported platform: $ARCH"
else
  ui_print "- Device platform: $ARCH"
fi

ui_print "- Extracting verify.sh"
unzip -o "$ZIPFILE" 'verify.sh' -d "$TMPDIR" >&2
if [ ! -f "$TMPDIR/verify.sh" ]; then
  ui_print "*********************************************************"
  ui_print "! Unable to extract verify.sh!"
  ui_print "! This zip may be corrupted, please try downloading again"
  abort    "*********************************************************"
fi
. "$TMPDIR/verify.sh"
extract "$ZIPFILE" 'customize.sh'  "$TMPDIR/.vunzip"
extract "$ZIPFILE" 'verify.sh'     "$TMPDIR/.vunzip"
extract "$ZIPFILE" 'sepolicy.rule' "$TMPDIR"

if [ "$KSU" ]; then
  ui_print "- Checking SELinux patches"
  if ! check_sepolicy "$TMPDIR/sepolicy.rule"; then
    ui_print "*********************************************************"
    ui_print "! ksud rejected our SELinux rules!"
    ui_print "! Please report this along with your ksud version"
    abort    "*********************************************************"
  fi
fi

ui_print "- Extracting module files"
extract "$ZIPFILE" 'action.sh'       "$MODPATH"
extract "$ZIPFILE" 'module.prop'     "$MODPATH"
extract "$ZIPFILE" 'post-fs-data.sh' "$MODPATH"
extract "$ZIPFILE" 'late-load.sh'    "$MODPATH"
extract "$ZIPFILE" 'service.sh'      "$MODPATH"
extract "$ZIPFILE" 'uninstall.sh'    "$MODPATH"
extract "$ZIPFILE" 'kernel-modules.conf' "$MODPATH"
mv "$TMPDIR/sepolicy.rule" "$MODPATH"

ui_print "- Extracting WebUI files"
mkdir "$MODPATH/webroot"
for webui_file in index.html kernelsu.js script.js style.css; do
  extract "$ZIPFILE" "webroot/$webui_file" "$MODPATH"
done

if [ "$API" -ge 37 ]; then
  if [ "$KSU" ]; then
    tracer_domain=ksu
  elif [ "$APATCH" ]; then
    tracer_domain=su
  else
    tracer_domain=magisk
  fi

  # The Android 17 native zygote is seized once, before it can fork a native isolated
  # service, and its mount namespace is repaired in place. The tracer reads the namespace
  # handle and the mount view of the target itself, so no extra access to another process'
  # /proc or nsfs entries is needed here. The rollback path opens the target's own
  # namespace before unshare so a failed cleanup can return it to the exact namespace it
  # entered from.
  #
  # Only rules go into sepolicy.rule: some ksud versions treat a '#' line as a malformed
  # statement and abort the install.
  cat >>"$MODPATH/sepolicy.rule" <<EOF
allow $tracer_domain zygote_next process ptrace
allow $tracer_domain app_zygote process ptrace
allow zygote_next unlabeled file { open read }
allow zygote_next zygote_next capability sys_chroot
EOF
  if [ "$KSU" ] && ! check_sepolicy "$MODPATH/sepolicy.rule"; then
    ui_print "! Android 17 zygote policy was rejected"
    abort "! Unable to apply Android 17 zygote policy"
  fi
fi

mkdir "$MODPATH/bin"
mkdir "$MODPATH/lib"
mkdir "$MODPATH/lib64"

if [ "$ARCH" = "x86" ]; then
  ui_print "- Extracting x86 libraries"
  extract "$ZIPFILE" 'bin/x86/zygiskd' "$MODPATH/bin" true
  mv "$MODPATH/bin/zygiskd" "$MODPATH/bin/zygiskd32"
  extract "$ZIPFILE" 'lib/x86/libzygisk.so' "$MODPATH/lib" true
  extract "$ZIPFILE" 'lib/x86/libzygisk_ptrace.so' "$MODPATH/bin" true
  mv "$MODPATH/bin/libzygisk_ptrace.so" "$MODPATH/bin/zygisk-ptrace32"
elif [ "$ARCH" = "x64" ]; then
  ui_print "- Extracting x64 libraries"
  extract "$ZIPFILE" 'bin/x86_64/zygiskd' "$MODPATH/bin" true
  mv "$MODPATH/bin/zygiskd" "$MODPATH/bin/zygiskd64"
  extract "$ZIPFILE" 'lib/x86_64/libzygisk.so' "$MODPATH/lib64" true
  extract "$ZIPFILE" 'lib/x86_64/libzygisk_ptrace.so' "$MODPATH/bin" true
  mv "$MODPATH/bin/libzygisk_ptrace.so" "$MODPATH/bin/zygisk-ptrace64"
elif [ "$ARCH" = "arm" ]; then
  ui_print "- Extracting arm libraries"
  extract "$ZIPFILE" 'bin/armeabi-v7a/zygiskd' "$MODPATH/bin" true
  mv "$MODPATH/bin/zygiskd" "$MODPATH/bin/zygiskd32"
  extract "$ZIPFILE" 'lib/armeabi-v7a/libzygisk.so' "$MODPATH/lib" true
  extract "$ZIPFILE" 'lib/armeabi-v7a/libzygisk_ptrace.so' "$MODPATH/bin" true
  mv "$MODPATH/bin/libzygisk_ptrace.so" "$MODPATH/bin/zygisk-ptrace32"
elif [ "$ARCH" = "arm64" ]; then
  ui_print "- Extracting arm64 libraries"
  extract "$ZIPFILE" 'bin/arm64-v8a/zygiskd' "$MODPATH/bin" true
  mv "$MODPATH/bin/zygiskd" "$MODPATH/bin/zygiskd64"
  extract "$ZIPFILE" 'lib/arm64-v8a/libzygisk.so' "$MODPATH/lib64" true
  extract "$ZIPFILE" 'lib/arm64-v8a/libzygisk_ptrace.so' "$MODPATH/bin" true
  mv "$MODPATH/bin/libzygisk_ptrace.so" "$MODPATH/bin/zygisk-ptrace64"
fi

if [ "$ARCH" = "arm64" ]; then
  case "$(uname -r)" in
    5.15.*-android13-8*) kernel_kmi=5.15-android13-8 ;;
    6.6.*-android15-8*) kernel_kmi=6.6-android15-8 ;;
    *) kernel_kmi= ;;
  esac
fi

if [ "$ARCH" = "arm64" ] && [ -n "$kernel_kmi" ]; then
  kernel_zip_path="kernel/arm64/$kernel_kmi/neozygisk_kernel.ko"
  if unzip -l "$ZIPFILE" "$kernel_zip_path" 2>/dev/null |
    grep -q 'neozygisk_kernel.ko'; then
    ui_print "- Extracting arm64 kernel module ($kernel_kmi)"
    mkdir -p "$MODPATH/kernel"
    rm -f "$MODPATH/kernel/neozygisk_lifecycle.ko" "$MODPATH/kernel/neozygisk_path_hide.ko"
    extract "$ZIPFILE" "$kernel_zip_path" "$MODPATH/kernel" true
  else
    ui_print "! No kernel module packaged for $(uname -r)"
  fi
elif [ "$ARCH" = "arm64" ]; then
  ui_print "! Unsupported kernel KMI: $(uname -r)"
fi

ui_print "- Setting permissions"
set_perm_recursive "$MODPATH/bin" 0 0 0755 0755
set_perm_recursive "$MODPATH/lib" 0 0 0755 0644 u:object_r:system_lib_file:s0
set_perm_recursive "$MODPATH/lib64" 0 0 0755 0644 u:object_r:system_lib_file:s0
set_perm_recursive "$MODPATH/webroot" 0 0 0755 0644
# This payload is only read by the root insmod path, not mounted into apps.
# Match the context Android's /data restorecon expects so boot does not log a
# per-file SELinux context failure for the kernel module.
[ -d "$MODPATH/kernel" ] &&
  set_perm_recursive "$MODPATH/kernel" 0 0 0755 0644 u:object_r:adb_data_file:s0

# The one script meant to be run by hand; the rest are sourced or started by a manager.
set_perm "$MODPATH/late-load.sh" 0 0 0755

# If Huawei's Maple is enabled, system_server is created with a special way which is out of Zygisk's control
HUAWEI_MAPLE_ENABLED=$(grep_prop ro.maple.enable)
if [ "$HUAWEI_MAPLE_ENABLED" = "1" ]; then
  ui_print "- Add ro.maple.enable=0"
  echo "ro.maple.enable=0" >>"$MODPATH/system.prop"
fi

# Monitor, daemon, injector and module scripts must all come from the same boot. The
# installer never swaps a live monitor in place.
rm -f "$WORK_DIRECTORY/pending-reboot"
ui_print "- Cold reboot required to activate NeoZygisk"
