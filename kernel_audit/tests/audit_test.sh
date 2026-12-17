#!/system/bin/sh

AUDIT=/proc/neozygisk_mnt_audit
BIN=/data/local/tmp/mountapi_probe
OUT=/data/local/tmp/nz_audit_events.txt
fail=0

check()
{
	if "$@" >/dev/null 2>&1; then
		return 0
	fi
	echo "FAIL: $*"
	fail=1
}

if [ "$(id -u)" != "0" ]; then
	echo "must run as root"
	exit 1
fi

if [ ! -r "$AUDIT" ]; then
	echo "missing $AUDIT"
	exit 1
fi

echo clear > "$AUDIT" || exit 1

timeout 20 "$BIN"
[ $? -eq 0 ] || fail=1
timeout 20 "$BIN" --ns
[ $? -eq 0 ] || fail=1
timeout 20 "$BIN" --comm-inject
[ $? -eq 0 ] || fail=1
timeout 20 "$BIN" --long-path
[ $? -eq 0 ] || fail=1

cat "$AUDIT" > "$OUT" || exit 1

check grep -q 'abi_version=5' "$OUT"
check grep -q 'snapshot_fallback=0' "$OUT"
check grep -q 'generation=[0-9]' "$OUT"
check grep -q ' euid=0 ' "$OUT"
check grep -q ' fsuid=0 ' "$OUT"

for op in 1 2 3 4 5 6 7 8 9; do
	check grep -q " op=$op " "$OUT"
done

check grep -q 'nz_api_src' "$OUT"
check grep -q 'nz_api_dst' "$OUT"
check grep -q 'dev=tmpfs' "$OUT"
check grep -q 'type=tmpfs' "$OUT"
check grep -q 'attr_set=0x2' "$OUT"
check grep -q 'attr_userns_fd=0' "$OUT"
check grep -q 'str_flags=0x21' "$OUT"

check grep -E ' op=4 .*mnt_id=[0-9]' "$OUT"
check grep -E ' op=5 .*mnt_id=[0-9]' "$OUT"
check grep -E ' op=4 .*target_ns_inode=0 ' "$OUT"
check grep -E ' op=5 .*target_ns_inode=0 ' "$OUT"
check grep -E ' op=7 .*ret=0 ' "$OUT"
check grep -E ' op=7 .*path=.*nz_pivot_new' "$OUT"
check grep -E ' op=8 .*target_ns_inode=[1-9]' "$OUT"
check grep -E ' op=9 .*target_ns_inode=[1-9]' "$OUT"

if grep -q '^fake=1' "$OUT"; then
	echo "FAIL: raw comm newline reached the output"
	fail=1
fi

check grep -Fq 'comm=nz\012fake=1' "$OUT"

rmdir /data/local/tmp/nz_pivot_new 2>/dev/null

head -1 "$OUT"

if [ "$fail" -ne 0 ]; then
	echo "---- audit tail ----"
	tail -20 "$OUT"
	exit 1
fi

echo "PASS: audit ABI v5 and all operations verified"
exit 0
