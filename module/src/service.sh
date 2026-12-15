#!/system/bin/sh

# A shim: the rules live in the tracer, which a manager cannot call directly because it
# invokes boot stages by file name. One tracer is installed, for the ABI it injects.
case "$0" in
  */*) MODDIR=${0%/*} ;;
  *) MODDIR=. ;;
esac
ERROR="zygisk-ptrace not found"
for TRACER in "$MODDIR/bin/zygisk-ptrace64" "$MODDIR/bin/zygisk-ptrace32"; do
  [ -f "$TRACER" ] || continue
  if [ -x "$TRACER" ]; then
    exec "$TRACER" stage service
  fi
  ERROR="$TRACER is not executable"
done
echo "NeoZygisk: $ERROR" >&2
exit 1
