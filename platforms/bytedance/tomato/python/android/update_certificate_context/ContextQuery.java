package local.reader.certprobe;

import android.app.Activity;
import android.app.Application;
import android.app.Instrumentation;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Bundle;
import android.util.Log;
import dalvik.system.PathClassLoader;
import java.io.File;
import java.lang.reflect.Method;
import java.security.MessageDigest;
import java.util.Arrays;
import org.json.JSONArray;
import org.json.JSONObject;

/** Runs only in the control application's own process. */
public final class ContextQuery extends Instrumentation {
    private static final String TRACE_TAG = "ReaderQueryControl";
    private boolean markCandidateCalls;

    private static Object fingerprints(Signature[] values) throws Exception {
        if (values == null) return JSONObject.NULL;
        JSONArray out = new JSONArray();
        for (Signature value : values) {
            StringBuilder text = new StringBuilder();
            for (byte b : MessageDigest.getInstance("SHA-256").digest(value.toByteArray())) {
                text.append(String.format("%02x", b & 255));
            }
            out.put(text.toString());
        }
        return out;
    }

    @Override public void onCreate(Bundle args) {
        super.onCreate(args);
        markCandidateCalls = args != null && "true".equals(args.getString("markCandidateCalls"));
        start();
    }

    @Override public void onStart() {
        Bundle report = new Bundle();
        JSONObject data = new JSONObject();
        try {
            Application app = (Application) getTargetContext().getApplicationContext();
            Context reader = app.createPackageContext("com.dragon.read", 0);
            PackageManager pm = reader.getPackageManager();
            PackageInfo installed = pm.getPackageInfo(reader.getPackageName(), PackageManager.GET_SIGNATURES);
            String base = installed.applicationInfo.sourceDir;
            ClassLoader loader = new PathClassLoader(base, app.getClassLoader());
            Class<?> utility = loader.loadClass("com.bytedance.common.utility.g");
            Method input = utility.getDeclaredMethod("f", Context.class);
            Method archive = utility.getDeclaredMethod("d", Context.class, String.class);
            Method compare = utility.getDeclaredMethod("c", Context.class, String.class);
            input.setAccessible(true);
            archive.setAccessible(true);
            compare.setAccessible(true);
            data.put("application", app.getPackageName()).put("query_package", reader.getPackageName())
                    .put("uid", android.os.Process.myUid()).put("pid", android.os.Process.myPid())
                    .put("android_installed", fingerprints(installed.signatures))
                    .put("before", fingerprints((Signature[]) input.invoke(null, reader)));
            Class<?> holder = loader.loadClass("com.dragon.read.app.App");
            holder.getMethod("provideApplication", Application.class).invoke(null, app);
            if (holder.getMethod("context").invoke(null) != app) throw new IllegalStateException("context mismatch");
            Signature[] current = (Signature[]) input.invoke(null, reader);
            data.put("after", fingerprints(current));
            JSONArray rows = new JSONArray();
            data.put("archives", rows);
            File candidate = new File(app.getExternalFilesDir(null), "candidate.apk");
            for (String path : new String[]{base, candidate.getAbsolutePath()}) {
                PackageInfo info = pm.getPackageArchiveInfo(path, PackageManager.GET_SIGNATURES);
                if (info == null || !reader.getPackageName().equals(info.packageName))
                    throw new IllegalStateException("missing archive identity");
                Signature[] other = (Signature[]) archive.invoke(null, reader, path);
                JSONObject row = new JSONObject().put("version", info.versionName)
                        .put("reader_archive", fingerprints(other)).put("android_archive", fingerprints(info.signatures));
                if (current != null && current.length > 0 && other != null && other.length > 0
                        && Arrays.equals(current, installed.signatures) && Arrays.equals(other, info.signatures)) {
                    boolean marked = markCandidateCalls && path.equals(candidate.getAbsolutePath());
                    if (marked) Log.i(TRACE_TAG, "begin compare");
                    Object equal = compare.invoke(null, reader, path);
                    if (marked) Log.i(TRACE_TAG, "end compare");
                    row.put("reader_comparison", equal);
                    if (marked) {
                        Method packageName = loader.loadClass("com.ss.android.update.a0")
                                .getDeclaredMethod("W", Context.class, String.class);
                        packageName.setAccessible(true);
                        Log.i(TRACE_TAG, "begin package");
                        Object name = packageName.invoke(null, reader, path);
                        Log.i(TRACE_TAG, "end package");
                        row.put("diagnostic_package", name);
                        data.put("marked_tid", android.os.Process.myTid());
                    }
                }
                rows.put(row);
            }
            report.putString("result", data.toString());
            finish(Activity.RESULT_OK, report);
        } catch (Exception | LinkageError e) {
            report.putString("partial", data.toString());
            report.putString("error", android.util.Log.getStackTraceString(e));
            finish(Activity.RESULT_CANCELED, report);
        }
    }
}
