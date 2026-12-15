#!/system/bin/sh

# Arms NeoZygisk on a system that is already up, by hand or from `ksud late-load`. Run it
# with --help for the options; everything it does lives in the tracer.
case "$0" in
  */*) MODDIR=${0%/*} ;;
  *) MODDIR=. ;;
esac
ERROR="zygisk-ptrace not found"
for TRACER in "$MODDIR/bin/zygisk-ptrace64" "$MODDIR/bin/zygisk-ptrace32"; do
  [ -f "$TRACER" ] || continue
  if [ -x "$TRACER" ]; then
    exec "$TRACER" stage late-load "$@"
  fi
  ERROR="$TRACER is not executable"
done
echo "NeoZygisk: $ERROR" >&2
exit 1
