import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.system.Os;
import android.system.StructStat;
import java.io.File;
import java.io.FileNotFoundException;
import java.security.MessageDigest;
import org.json.JSONArray;
import org.json.JSONObject;

/** Observe a readable APK across removal of its pathname; the observer never removes it. */
public final class ObserveArchiveAfterRemoval {
    private static Object query(PackageManager manager, String path) throws Exception {
        PackageInfo info = manager.getPackageArchiveInfo(path, PackageManager.GET_SIGNATURES);
        if (info == null) return JSONObject.NULL;
        JSONObject result = new JSONObject();
        result.put("package", info.packageName);
        result.put("version", info.versionName);
        JSONArray signers = new JSONArray();
        if (info.signatures != null) {
            for (Signature signer : info.signatures) {
                StringBuilder hex = new StringBuilder();
                for (byte b : MessageDigest.getInstance("SHA-256").digest(signer.toByteArray())) {
                    hex.append(String.format("%02x", b & 255));
                }
                signers.put(hex.toString());
            }
        }
        return result.put("signatures", signers);
    }

    private static ParcelFileDescriptor open(File file, long deadline) throws Exception {
        while (true) {
            try {
                return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY);
            } catch (FileNotFoundException e) {
                if (file.exists() || SystemClock.elapsedRealtime() >= deadline) throw e;
                SystemClock.sleep(50);
            }
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 2 || !new File(args[1]).isAbsolute()
                || !(args[0].equals("control") || args[0].equals("watch") || args[0].equals("sample"))) {
            throw new IllegalArgumentException("expected control|watch|sample ABSOLUTE_APK_PATH");
        }
        Looper.prepareMainLooper();
        Class<?> threadClass = Class.forName("android.app.ActivityThread");
        Object thread = threadClass.getMethod("systemMain").invoke(null);
        Context ctx = (Context) threadClass.getMethod("getSystemContext").invoke(thread);
        PackageManager manager = ctx.getPackageManager();
        File file = new File(args[1]);
        boolean control = args[0].equals("control");
        if (control != file.isFile()) throw new IllegalStateException("unexpected initial file state");
        long deadline = SystemClock.elapsedRealtime() + 360000;
        System.out.println("ready");
        try (ParcelFileDescriptor held = open(file, deadline)) {
            String fdPath = "/proc/self/fd/" + held.getFd();
            StructStat opened = Os.fstat(held.getFileDescriptor());
            JSONObject result = new JSONObject().put("mode", args[0]).put("links_at_open", opened.st_nlink);
            if (control) {
                result.put("path_before", query(manager, file.getPath()));
                result.put("descriptor_before", query(manager, fdPath));
            }
            System.out.println("opened");
            if (args[0].equals("sample")) {
                JSONArray samples = new JSONArray();
                for (int i = 0; i < 4 && file.isFile(); i++) {
                    long startMs = System.currentTimeMillis();
                    Object archive = query(manager, file.getPath());
                    long endMs = System.currentTimeMillis();
                    samples.put(new JSONObject().put("start_ms", startMs).put("end_ms", endMs)
                            .put("archive", archive));
                    if (archive == JSONObject.NULL) break;
                    SystemClock.sleep(100);
                }
                result.put("path_queries", samples);
            }
            while (file.exists() && SystemClock.elapsedRealtime() < deadline) SystemClock.sleep(20);
            if (file.exists()) throw new IllegalStateException("path remained present");
            StructStat after = Os.fstat(held.getFileDescriptor());
            result.put("same_inode", opened.st_dev == after.st_dev && opened.st_ino == after.st_ino);
            result.put("links_after", after.st_nlink).put("bytes_after", after.st_size);
            result.put("path_after", query(manager, file.getPath()));
            result.put("descriptor_after", query(manager, fdPath));
            System.out.println(result);
        }
        System.exit(0);
    }
}
