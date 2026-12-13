#!/system/bin/sh

# Arms NeoZygisk on a system that is already up, by hand or from `ksud late-load`. Run it
# with --help for the options; everything it does lives in the tracer.
case "$0" in
  */*) MODDIR=${0%/*} ;;
  *) MODDIR=. ;;
esac
TRACER=$MODDIR/bin/zygisk-ptrace64
[ -f "$TRACER" ] || TRACER=$MODDIR/bin/zygisk-ptrace32
exec "$TRACER" stage late-load "$@"
