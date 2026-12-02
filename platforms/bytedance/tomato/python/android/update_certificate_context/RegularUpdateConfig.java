package local.reader.certprobe;

import android.app.Activity;
import android.app.Application;
import android.app.Instrumentation;
import android.content.res.loader.ResourcesLoader;
import android.content.res.loader.ResourcesProvider;
import android.os.Build;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import dalvik.system.PathClassLoader;
import java.io.File;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import org.json.JSONArray;
import org.json.JSONObject;

/** Observe a newly initialized updater inside the control application. */
public final class RegularUpdateConfig extends Instrumentation {
    private boolean missingSource;

    private static Field field(Class<?> type, String name) throws ReflectiveOperationException {
        Field value = type.getDeclaredField(name);
        value.setAccessible(true);
        return value;
    }

    @Override public void onCreate(Bundle args) {
        super.onCreate(args);
        missingSource = args != null && "true".equals(args.getString("missingSource"));
        start();
    }

    private static JSONObject checkMissingSource(Application app, ClassLoader loader, Class<?> type,
            Object updater, File source, File target, JSONArray events) throws Exception {
        Path root = app.getExternalFilesDir(null).getCanonicalFile().toPath();
        Path work = root.resolve("update");
        Path from = source.getCanonicalFile().toPath();
        Path to = target.getCanonicalFile().toPath();
        if (!from.equals(work.resolve("update.apk.part")) || !to.equals(work.resolve("update.apk")))
            throw new IllegalStateException("unexpected destination for the control");
        Files.createDirectories(work);
        if (!Files.notExists(from) || !Files.notExists(to)) throw new IllegalStateException("expected absent files");
        Method complete = type.getDeclaredMethod("S", boolean.class, boolean.class,
                loader.loadClass("com.ss.android.update.x$b"));
        complete.setAccessible(true);
        int before = events.length();
        complete.invoke(updater, true, false, null);
        JSONArray received = new JSONArray();
        for (int i = before; i < events.length(); i++) received.put(events.get(i));
        return new JSONObject().put("source_absent_after", Files.notExists(from))
                .put("target_absent_after", Files.notExists(to)).put("events", received);
    }

    @Override public void onStart() {
        Bundle report = new Bundle();
        try {
            Application app = (Application) getTargetContext().getApplicationContext();
            android.content.pm.PackageInfo reader = app.getPackageManager().getPackageInfo("com.dragon.read", 0);
            String base = reader.applicationInfo.sourceDir;
            if (Build.VERSION.SDK_INT < 30) throw new UnsupportedOperationException("requires Android 11 or later");
            try (ParcelFileDescriptor file = ParcelFileDescriptor.open(new File(base), ParcelFileDescriptor.MODE_READ_ONLY)) {
                ResourcesLoader resources = new ResourcesLoader();
                resources.addProvider(ResourcesProvider.loadFromApk(file));
                app.getResources().addLoaders(resources);
            }
            ClassLoader loader = new PathClassLoader(base, app.getClassLoader());
            loader.loadClass("com.dragon.read.app.App").getMethod("provideApplication", Application.class)
                    .invoke(null, app);
            Class<?> common = loader.loadClass("com.bytedance.services.app.common.context.api.AppCommonContext");
            Object context = Proxy.newProxyInstance(loader, new Class<?>[]{common}, (obj, method, args) -> {
                if (method.getName().equals("getContext")) return app;
                if (method.getName().equals("getUpdateVersionCode") || method.getName().equals("getVersionCode"))
                    return Math.toIntExact(reader.getLongVersionCode());
                if (method.getName().equals("getVersion")) return reader.versionName;
                throw new UnsupportedOperationException(method.getName());
            });
            Class<?> services = loader.loadClass("com.bytedance.news.common.service.manager.ServiceManager");
            Method register = services.getMethod("registerService", Class.class, Object.class);
            register.invoke(null, common, context);
            JSONArray events = new JSONArray();
            if (missingSource) {
                Class<?> log = loader.loadClass("com.service.middleware.applog.ApplogService");
                Object listener = Proxy.newProxyInstance(loader, new Class<?>[]{log}, (obj, method, args) -> {
                    if (!method.getName().equals("onEvent") || args.length != 7)
                        throw new UnsupportedOperationException(method.getName());
                    JSONObject data = (JSONObject) args[6];
                    JSONObject observed = new JSONObject();
                    for (String key : new String[]{"success", "wrong_apk", "apk_package", "errorMsg",
                            "package_download_state", "fail_reason_download", "status", "error_msg"}) {
                        if (data.has(key)) observed.put(key, data.get(key));
                    }
                    events.put(new JSONObject().put("event", args[2]).put("label", args[3]).put("data", observed));
                    return null;
                });
                register.invoke(null, log, listener);
                if (services.getMethod("getService", Class.class).invoke(null, log) != listener)
                    throw new IllegalStateException("local receiver unavailable");
            }
            Class<?> type = loader.loadClass("com.ss.android.update.a0");
            Object updater = type.getMethod("b0").invoke(null);
            File target = new File((String) field(type, "g").get(updater));
            File source = new File((String) field(type, "h").get(updater));
            JSONObject result = new JSONObject().put("pid", android.os.Process.myPid())
                    .put("context", app.getPackageName()).put("source", source.getName())
                    .put("target", target.getName()).put("same_directory", target.getParentFile().equals(source.getParentFile()))
                    .put("reject_signature_mismatch", field(type, "a").getBoolean(updater));
            if (missingSource) result.put("completion", checkMissingSource(app, loader, type, updater, source, target, events));
            report.putString("result", result.toString());
            finish(Activity.RESULT_OK, report);
        } catch (Exception | LinkageError e) {
            report.putString("error", android.util.Log.getStackTraceString(e));
            finish(Activity.RESULT_CANCELED, report);
        }
    }
}
