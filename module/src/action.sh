#!/system/bin/sh

case "$0" in
  */*) MODDIR=${0%/*} ;;
  *) MODDIR=. ;;
esac
TRACER=$MODDIR/bin/zygisk-ptrace64
[ -f "$TRACER" ] || TRACER=$MODDIR/bin/zygisk-ptrace32
exec "$TRACER" status
