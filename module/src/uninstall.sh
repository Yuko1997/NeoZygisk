#!/system/bin/sh

TMP_PATH=@WORK_DIRECTORY@

# Best effort: the runtime module may be pinned by a running monitor until the next
# reboot, and a failure here must not block uninstalling the module files.  The two
# legacy names are kept so an in-place upgrade from the split-module release cleans up.
rmmod neozygisk_kernel 2>/dev/null
rmmod neozygisk_path_hide 2>/dev/null
rmmod neozygisk_lifecycle 2>/dev/null

rm -rf "$TMP_PATH"
