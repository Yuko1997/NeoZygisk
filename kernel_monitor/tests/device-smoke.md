# Device Smoke Checklist

Only run this on an authorized test device. Do not use screenshots as a
substitute for command output.

1. Build the module and tools, then push them:

   ```sh
   adb push argusdroid.ko /data/local/tmp/
   adb push tools/target/aarch64-linux-android/release/argusd /data/local/tmp/
   adb push tools/target/aarch64-linux-android/release/argusctl /data/local/tmp/
   adb shell su -c 'chmod 700 /data/local/tmp/argusd /data/local/tmp/argusctl'
   ```

2. Load the module and verify the default state:

   ```sh
   adb shell su -c 'insmod /data/local/tmp/argusdroid.ko ring_slots=256 slot_size=8192'
   adb shell su -c 'cat /proc/argusdroid_ctl'
   ```

3. Start a small capture with a known UID:

   ```sh
   adb shell su -c '/data/local/tmp/argusctl --ctl /proc/argusdroid_ctl start \
     --uids 10123 \
     --events exec,file,proc,net,ipc,mem,kernel,sec,behavior,syscall \
     --actions default \
     --syscalls default \
     --profile full --rate 5000'
   ```

4. Read events in the background:

   ```sh
   adb shell su -c 'nohup /data/local/tmp/argusd \
     --stream /proc/argusdroid --out /data/local/tmp/argusdroid.ndjson \
     --sqlite /data/local/tmp/argusdroid.db \
     >/data/local/tmp/argusd.log 2>&1 &'
   ```

5. Generate known activity from the target UID, then stop:

   ```sh
   adb shell su -c '/data/local/tmp/argusctl --ctl /proc/argusdroid_ctl stop'
   adb shell su -c '/data/local/tmp/argusctl --ctl /proc/argusdroid_ctl status'
   adb shell su -c 'pkill -f /data/local/tmp/argusd || true'
   ```

6. Inspect the output:

   ```sh
   adb shell su -c 'head -n 20 /data/local/tmp/argusdroid.ndjson'
   adb shell su -c 'sqlite3 /data/local/tmp/argusdroid.db "select count(*) from events;"'
   adb shell su -c 'logcat -d | grep argusdroid'
   ```

7. Verify negative paths:

   - `start` twice returns `-EBUSY`.
   - `reset`/configuration changes while running return `-EBUSY`.
   - A second open of `/proc/argusdroid` returns `-EBUSY`.
   - A read buffer smaller than one record returns `-EINVAL`.
   - `rmmod` stays busy while a reader or control file is open.
   - After all readers close, `rmmod argusdroid` succeeds and both proc files
     disappear.
   - `argusctl status` shows `probe_fail` and `buf_*` counters.
   - Trigger an open/ptrace/connect to verify `ARGUS_EVF_SEMANTIC` events.
   - Call a Binder service and confirm `IPC_BINDER_TX` metadata.
