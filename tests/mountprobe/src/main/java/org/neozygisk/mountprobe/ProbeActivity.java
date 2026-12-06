package org.neozygisk.mountprobe;

import android.app.Activity;
import android.os.Bundle;
import android.os.Process;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/**
 * Unprivileged witness for the mount isolation: runs as an ordinary app uid, reads its own
 * mount table, and reports what a module-provided path looks like from inside the app.
 *
 * Results go to logcat under the NZMountProbe tag; the activity has no UI and finishes.
 */
public class ProbeActivity extends Activity {
    private static final String TAG = "NZMountProbe";
    /** Provided only by the oplusEnhanceCust module mount; absent from the stock tree. */
    private static final String MODULE_ONLY = "/data/oplus/os/bpm/sys_elsa_config_list.xml";
    /** Overmounted by bindhosts, so the inode says which view the app resolved. */
    private static final String OVERMOUNTED = "/system/etc/hosts";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        try {
            run();
        } catch (Throwable t) {
            Log.e(TAG, "probe failed", t);
        }
        finish();
    }

    private void run() throws Exception {
        List<String> moduleMounts = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(new FileReader("/proc/self/mountinfo"))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String[] fields = line.split(" ");
                if (fields.length > 4
                        && (fields[3].startsWith("/adb/modules")
                        || fields[4].startsWith("/data/adb/modules"))) {
                    moduleMounts.add(fields[4] + "<-" + fields[3]);
                }
            }
        }

        Log.i(TAG, "uid=" + Process.myUid() + " module_mounts=" + moduleMounts.size()
                + " " + moduleMounts);
        Log.i(TAG, "module_only " + describe(MODULE_ONLY));
        Log.i(TAG, "overmounted " + describe(OVERMOUNTED) + " sha256=" + sha256(OVERMOUNTED));
        String targets = getIntent().getStringExtra("targets");
        if (targets != null) {
            for (String target : targets.split(",")) {
                Log.i(TAG, "target " + describe(target) + " sample=" + sample(target));
            }
        }

        File positive = new File(getFilesDir(), "positive.txt");
        try (FileOutputStream out = new FileOutputStream(positive)) {
            out.write("ok".getBytes());
        }
        Log.i(TAG, "positive own_file=ok size=" + positive.length());
    }

    private String describe(String path) {
        try {
            StructStat stat = Os.stat(path);
            return path + " ok ino=" + stat.st_ino + " size=" + stat.st_size;
        } catch (ErrnoException e) {
            return path + " errno=" + e.errno + " " + OsConstants.errnoName(e.errno);
        }
    }

    private String sha256(String path) {
        try (InputStream in = new FileInputStream(path)) {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) > 0) {
                digest.update(buffer, 0, read);
            }
            StringBuilder hex = new StringBuilder();
            for (byte b : digest.digest()) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (Exception e) {
            return "error:" + e;
        }
    }

    private String sample(String path) {
        try (InputStream in = new FileInputStream(path)) {
            byte[] buffer = new byte[24];
            int read = in.read(buffer);
            return read <= 0 ? "" : new String(buffer, 0, read).trim();
        } catch (Exception e) {
            return "unreadable";
        }
    }
}
