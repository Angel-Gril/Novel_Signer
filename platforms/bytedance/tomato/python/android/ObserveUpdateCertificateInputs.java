import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Looper;
import android.util.Log;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.security.MessageDigest;
import org.json.JSONArray;
import org.json.JSONObject;

/** Read certificate inputs in a standalone process using the installed reader's package context. */
public final class ObserveUpdateCertificateInputs {
    private static Object fingerprints(Signature[] certificates) throws Exception {
        if (certificates == null) return JSONObject.NULL;
        JSONArray values = new JSONArray();
        for (Signature cert : certificates) {
            StringBuilder hex = new StringBuilder();
            for (byte b : MessageDigest.getInstance("SHA-256").digest(cert.toByteArray())) {
                hex.append(String.format("%02x", b & 255));
            }
            values.put(hex.toString());
        }
        return values;
    }

    private static JSONObject packageQuery(Class<?> utility, PackageManager pm, String name) throws Exception {
        Method lookup = utility.getDeclaredMethod("b", PackageManager.class, String.class, int.class);
        lookup.setAccessible(true);
        JSONObject result = new JSONObject();
        try {
            PackageInfo info = (PackageInfo) lookup.invoke(null, pm, name, PackageManager.GET_SIGNATURES);
            result.put("signatures", info == null ? JSONObject.NULL : fingerprints(info.signatures));
        } catch (InvocationTargetException wrapper) {
            Throwable cause = wrapper.getCause();
            result.put("exception", cause.getClass().getName()).put("message", cause.getMessage());
            JSONArray frames = new JSONArray();
            for (StackTraceElement frame : cause.getStackTrace()) {
                frames.put(frame.getClassName() + "." + frame.getMethodName());
            }
            result.put("frames", frames);
        }
        return result;
    }

    public static void main(String[] args) throws Exception {
        boolean captureQuery = args.length == 1 && args[0].equals("--installed-stack");
        boolean installedOnly = captureQuery || (args.length == 1 && args[0].equals("--installed-only"));
        if (!installedOnly && (args.length != 1 || !args[0].startsWith("/"))) {
            throw new IllegalArgumentException("expected APK path, --installed-only or --installed-stack");
        }
        Looper.prepareMainLooper();
        Class<?> thread = Class.forName("android.app.ActivityThread");
        Context system = (Context) thread.getMethod("getSystemContext").invoke(thread.getMethod("systemMain").invoke(null));
        Context reader = system.createPackageContext("com.dragon.read", 0);
        PackageManager pm = reader.getPackageManager();
        PackageInfo installed = pm.getPackageInfo(reader.getPackageName(), PackageManager.GET_SIGNATURES);
        Class<?> utility = Class.forName("com.bytedance.common.utility.g");
        Method installedInput = utility.getDeclaredMethod("f", Context.class);
        Method archiveInput = utility.getDeclaredMethod("d", Context.class, String.class);
        installedInput.setAccessible(true);
        archiveInput.setAccessible(true);
        JSONObject result = new JSONObject().put("context", reader.getPackageName())
                .put("uid", android.os.Process.myUid()).put("installed_version", installed.versionName);
        result.put("android_installed", fingerprints(installed.signatures));
        if (installedOnly) Log.i("ReaderInstalledQuery", "begin");
        result.put("reader_installed", fingerprints((Signature[]) installedInput.invoke(null, reader)));
        if (installedOnly) {
            Log.i("ReaderInstalledQuery", "end");
            if (captureQuery) result.put("package_query", packageQuery(utility, pm, reader.getPackageName()));
            System.out.println(result);
            System.exit(0);
        }
        JSONArray archives = new JSONArray();
        for (String path : new String[]{installed.applicationInfo.sourceDir, args[0]}) {
            PackageInfo archive = pm.getPackageArchiveInfo(path, PackageManager.GET_SIGNATURES);
            if (archive == null || !reader.getPackageName().equals(archive.packageName)) {
                throw new IllegalStateException("unexpected archive metadata");
            }
            archives.put(new JSONObject().put("version", archive.versionName)
                    .put("android_archive", fingerprints(archive.signatures))
                    .put("reader_archive", fingerprints((Signature[]) archiveInput.invoke(null, reader, path))));
        }
        System.out.println(result.put("archives", archives));
        System.exit(0);
    }
}
