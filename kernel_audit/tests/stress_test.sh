#!/system/bin/sh

AUDIT=/proc/neozygisk_mnt_audit
BIN=/data/local/tmp/mountapi_probe
OUT=/data/local/tmp/nz_audit_stress.txt
fail=0

if [ "$(id -u)" != "0" ]; then
	echo "must run as root"
	exit 1
fi

echo clear > "$AUDIT" || exit 1

i=0
while [ "$i" -lt 80 ]; do
	timeout 20 "$BIN" >/dev/null || {
		echo "normal probe failed at $i"
		exit 1
	}
	i=$((i + 1))
done

i=0
while [ "$i" -lt 5 ]; do
	timeout 20 "$BIN" --ns >/dev/null || {
		echo "namespace probe failed at $i"
		exit 1
	}
	i=$((i + 1))
done

cat "$AUDIT" > "$OUT" || exit 1
head -1 "$OUT"

grep -q 'buffered=1024' "$OUT" || fail=1
grep -q 'dropped=[1-9]' "$OUT" || fail=1
grep -q 'snapshot_fallback=0' "$OUT" || fail=1
for field in mount umount move fsmount open_tree mount_setattr pivot_root ns_create ns_set; do
	grep -q "${field}_nmissed=0" "$OUT" || fail=1
done

rmdir /data/local/tmp/nz_pivot_new 2>/dev/null

if [ "$fail" -ne 0 ]; then
	echo "stress validation failed"
	exit 1
fi

echo "PASS: 80 mount probes, 5 namespace probes, ring overflow"
exit 0
