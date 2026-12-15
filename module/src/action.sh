#!/system/bin/sh

case "$0" in
  */*) MODDIR=${0%/*} ;;
  *) MODDIR=. ;;
esac
ERROR="zygisk-ptrace not found"
for TRACER in "$MODDIR/bin/zygisk-ptrace64" "$MODDIR/bin/zygisk-ptrace32"; do
  [ -f "$TRACER" ] || continue
  if [ -x "$TRACER" ]; then
    exec "$TRACER" status
  fi
  ERROR="$TRACER is not executable"
done
echo "NeoZygisk: $ERROR" >&2
exit 1
