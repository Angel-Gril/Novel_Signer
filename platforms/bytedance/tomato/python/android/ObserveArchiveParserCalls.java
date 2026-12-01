import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Looper;
import android.util.Log;
import java.util.Arrays;

/** Mark individual package-manager queries for comparison with updater parser warnings. */
public final class ObserveArchiveParserCalls {
    private static final String TAG = "ReaderParseControl";
    private static final String PACKAGE = "com.dragon.read";

    private static PackageInfo query(PackageManager manager, String path, String label) throws Exception {
        Log.i(TAG, "begin " + label);
        PackageInfo info = path == null
                ? manager.getPackageInfo(PACKAGE, PackageManager.GET_SIGNATURES)
                : manager.getPackageArchiveInfo(path, PackageManager.GET_SIGNATURES);
        if (info == null || !PACKAGE.equals(info.packageName) || info.signatures == null
                || info.signatures.length == 0) {
            throw new IllegalStateException("missing package identity for " + label);
        }
        Log.i(TAG, "end " + label);
        return info;
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1 || !args[0].startsWith("/")) {
            throw new IllegalArgumentException("expected an absolute path to the archive");
        }
        Looper.prepareMainLooper();
        Class<?> threadClass = Class.forName("android.app.ActivityThread");
        Object thread = threadClass.getMethod("systemMain").invoke(null);
        Context context = (Context) threadClass.getMethod("getSystemContext").invoke(thread);
        PackageManager manager = context.getPackageManager();
        PackageInfo single = query(manager, args[0], "single");
        PackageInfo installed = query(manager, null, "installed");
        PackageInfo first = query(manager, args[0], "pair1");
        PackageInfo second = query(manager, args[0], "pair2");
        if (!Arrays.equals(single.signatures, first.signatures) || !Arrays.equals(first.signatures, second.signatures)) {
            throw new IllegalStateException("inconsistent archive signatures");
        }
        System.out.println("archive_version=" + single.versionName + " installed_version=" + installed.versionName
                + " signatures_equal=" + Arrays.equals(installed.signatures, single.signatures)
                + " pid=" + android.os.Process.myPid());
        System.exit(0);
    }
}
