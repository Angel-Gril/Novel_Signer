package local.reader.certprobe;

import android.app.Activity;
import android.app.Application;
import android.app.Instrumentation;
import android.content.Context;
import android.content.res.loader.ResourcesLoader;
import android.content.res.loader.ResourcesProvider;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.os.SystemClock;
import dalvik.system.PathClassLoader;
import java.io.File;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.json.JSONArray;
import org.json.JSONObject;

/** Observe a newly initialized updater inside the control application. */
public final class RegularUpdateConfig extends Instrumentation {
    private boolean missingSource;
    private String candidateContext;
    private boolean queuedFailure;
    private boolean captureReaderLog;
    private boolean deliverReaderLog;
    private boolean blockRename;
    private boolean timeDirect;
    private final CountDownLatch failureReported = new CountDownLatch(1);

    private static Field field(Class<?> type, String name) throws ReflectiveOperationException {
        Field value = type.getDeclaredField(name);
        value.setAccessible(true);
        return value;
    }

    @Override public void onCreate(Bundle args) {
        super.onCreate(args);
        missingSource = args != null && "true".equals(args.getString("missingSource"));
        candidateContext = args == null ? null : args.getString("candidateContext");
        queuedFailure = args != null && "true".equals(args.getString("queuedFailure"));
        captureReaderLog = args != null && "true".equals(args.getString("captureReaderLog"));
        deliverReaderLog = args != null && "true".equals(args.getString("deliverReaderLog"));
        blockRename = args != null && "true".equals(args.getString("blockRename"));
        timeDirect = args != null && "true".equals(args.getString("timeDirect"));
        start();
    }

    private static JSONObject cacheCounts(Method readCache) throws Exception {
        int control = 0;
        int signatureError = 0;
        for (Object row : (List<?>) readCache.invoke(null, "default")) {
            Class<?> record = row.getClass();
            if (record.getField("level").getInt(row) != android.util.Log.ERROR) continue;
            Object tag = record.getField("tag").get(row);
            if (!"ReaderCacheControl".equals(tag) && !"UpdateHelper".equals(tag)) continue;
            Object message = record.getField("msg").get(row);
            if ("ReaderCacheControl".equals(tag) && "cache writer ready".equals(message)) control++;
            if ("UpdateHelper".equals(tag) && "sign check error".equals(message)) signatureError++;
        }
        return new JSONObject().put("control_errors", control).put("signature_errors", signatureError);
    }

    private JSONObject queueFailure(Class<?> type, Object updater) throws Exception {
        Handler handler = (Handler) field(type, "e").get(updater);
        Looper main = Looper.getMainLooper();
        if (handler.getLooper() != main) throw new IllegalStateException("unexpected update looper");
        String dispatch = ">>>>> Dispatching to " + handler + " null: 4";
        CountDownLatch dispatched = new CountDownLatch(1);
        int[] dispatchTid = new int[1];
        long[] dispatchNanos = new long[1];
        runOnMainSync(() -> main.setMessageLogging(line -> {
            if (dispatch.equals(line)) {
                dispatchNanos[0] = SystemClock.elapsedRealtimeNanos();
                dispatchTid[0] = Process.myTid();
                dispatched.countDown();
            }
        }));
        try {
            type.getMethod("a", boolean.class, boolean.class).invoke(updater, true, false);
            if (!failureReported.await(10, TimeUnit.SECONDS))
                throw new IllegalStateException("missing terminal failure event");
            if (!dispatched.await(10, TimeUnit.SECONDS))
                throw new IllegalStateException("no main dispatch of failure message 4");
            return new JSONObject().put("message", 4).put("dispatch_tid", dispatchTid[0])
                    .put("dispatch_begin_ns", dispatchNanos[0])
                    .put("caller_tid", Process.myTid());
        } finally {
            runOnMainSync(() -> main.setMessageLogging(null));
        }
    }

    private JSONObject deliverCache(ClassLoader loader, Method readCache) throws Exception {
        Class<?> sink = loader.loadClass("com.dragon.read.base.depend.j");
        Class<?> backend = loader.loadClass("com.dragon.read.component.base.NsBaseUtilsDependImpl");
        Object consumer = backend.getConstructor().newInstance();
        Method consume = backend.getMethod("consumeCacheRecords", sink, List.class);
        Method write = sink.getMethod("a", int.class, String.class, String.class);
        final String marker = "end of cache delivery control";
        loader.loadClass("com.bytedance.common.utility.Logger").getMethod("e", String.class, String.class)
                .invoke(null, "ReaderCacheControl", marker);
        List<?> cache = (List<?>) readCache.invoke(null, "default");
        List<JSONArray> expected = new ArrayList<>();
        int signatures = 0, decorated = 0, controls = 0;
        Object endRecord = null;
        for (Object row : cache) {
            Class<?> type = row.getClass();
            int level = type.getField("level").getInt(row);
            String tag = (String) type.getField("tag").get(row);
            String raw = (String) type.getField("msg").get(row);
            String full = (String) type.getMethod("getFullMsg").invoke(row);
            expected.add(new JSONArray().put(level).put(tag).put(full));
            if (level == android.util.Log.ERROR && "UpdateHelper".equals(tag) && "sign check error".equals(raw)) {
                signatures++;
                if (full.startsWith("\u3010LogDelayed->") && full.endsWith("\u3011" + raw)) decorated++;
            }
            if (level == android.util.Log.ERROR && "ReaderCacheControl".equals(tag)) {
                if ("cache writer ready".equals(raw)) controls++;
                if (marker.equals(raw)) {
                    endRecord = row;
                    break;
                }
            }
        }
        if (endRecord == null || controls != 1) throw new IllegalStateException("missing cache control");
        final Object endOfBatch = endRecord;
        if (!cache.contains(endOfBatch)) throw new IllegalStateException("marker already removed");
        LinkedBlockingQueue<JSONArray> received = new LinkedBlockingQueue<>();
        Object writer = Proxy.newProxyInstance(loader, new Class<?>[]{sink}, (obj, method, args) -> {
            if (!method.equals(write)) throw new UnsupportedOperationException(method.getName());
            received.add(new JSONArray().put(args[0]).put(args[1]).put(args[2]).put(Process.myTid())
                    .put(cache.contains(endOfBatch)));
            return null;
        });
        consume.invoke(consumer, writer, cache);
        int worker = 0;
        long deadline = SystemClock.elapsedRealtime() + 10000;
        for (JSONArray row : expected) {
            JSONArray observed = received.poll(Math.max(0, deadline - SystemClock.elapsedRealtime()), TimeUnit.MILLISECONDS);
            if (observed == null || row.getInt(0) != observed.getInt(0)
                    || !row.get(1).equals(observed.get(1)) || !row.get(2).equals(observed.get(2)))
                throw new IllegalStateException("cache delivery missing, reordered or changed");
            if (observed.getBoolean(4)) throw new IllegalStateException("end marker still cached at delivery");
            int tid = observed.getInt(3);
            if (tid == Process.myTid() || (worker != 0 && worker != tid))
                throw new IllegalStateException("unexpected delivery thread");
            worker = tid;
        }
        return new JSONObject().put("records_through_marker", expected.size()).put("worker_tid", worker)
                .put("caller_tid", Process.myTid()).put("signature_errors", signatures)
                .put("marker_absent_at_every_delivery", true)
                .put("delayed_signature_errors", decorated).put("cache_after_delivery", cacheCounts(readCache));
    }

    private JSONObject checkCompletion(Application app, ClassLoader loader, Class<?> type,
            Object updater, File source, File target, JSONArray events) throws Exception {
        Path root = app.getExternalFilesDir(null).getCanonicalFile().toPath();
        Path work = root.resolve("update");
        Path from = source.getCanonicalFile().toPath();
        Path to = target.getCanonicalFile().toPath();
        if (!from.equals(work.resolve("update.apk.part")) || !to.equals(work.resolve("update.apk")))
            throw new IllegalStateException("unexpected destination for the control");
        Files.createDirectories(work);
        if (!Files.notExists(to)) throw new IllegalStateException("expected absent target");
        JSONObject result = new JSONObject();
        if (candidateContext != null) {
            if (!Files.isRegularFile(from) || !field(type, "a").getBoolean(updater))
                throw new IllegalStateException("need regular input and enabled signature rejection");
            android.content.pm.PackageInfo archive = app.getPackageManager().getPackageArchiveInfo(from.toString(), 0);
            if (archive == null || !"com.dragon.read".equals(archive.packageName))
                throw new IllegalStateException("expected reader archive");
            // Both runs use paths initialized in this control application's own storage.
            Field query = field(type, "d");
            if (candidateContext.equals("reader"))
                query.set(updater, app.createPackageContext("com.dragon.read", 0));
            result.put("query_package", ((Context) query.get(updater)).getPackageName())
                    .put("candidate_version", archive.versionName)
                    .put("bytes_before", Files.size(from));
        } else if (!Files.notExists(from)) {
            throw new IllegalStateException("expected absent source");
        }
        Path marker = to.resolve("rename-control");
        if (blockRename) {
            Files.createDirectory(to);
            Files.createFile(marker);
        }
        int before = events.length();
        Method readCache = null;
        if (captureReaderLog) {
            Class<?> logger = loader.loadClass("com.bytedance.common.utility.Logger");
            Class<?> writer = loader.loadClass("uj2.k");
            logger.getMethod("registerLogHandler", writer.getSuperclass()).invoke(null,
                    writer.getDeclaredConstructor().newInstance());
            readCache = loader.loadClass("com.dragon.read.base.util.LogWrapper")
                    .getDeclaredMethod("getCachedLogRecordByBiz", String.class);
            readCache.setAccessible(true);
            result.put("cache_initial", cacheCounts(readCache));
            logger.getMethod("e", String.class, String.class).invoke(null, "ReaderCacheControl", "cache writer ready");
            result.put("cache_before", cacheCounts(readCache));
        }
        if (queuedFailure) {
            result.put("dispatch", queueFailure(type, updater));
        } else {
            Method complete = type.getDeclaredMethod("S", boolean.class, boolean.class,
                    loader.loadClass("com.ss.android.update.x$b"));
            complete.setAccessible(true);
            if (timeDirect) {
                long elapsed = android.os.SystemClock.elapsedRealtimeNanos();
                long begin = System.currentTimeMillis();
                complete.invoke(updater, true, false, null);
                long end = System.currentTimeMillis();
                long duration = android.os.SystemClock.elapsedRealtimeNanos() - elapsed;
                result.put("direct_window", new JSONObject().put("begin_ms", begin).put("end_ms", end)
                        .put("elapsed_ns", duration).put("tid", Process.myTid()));
            } else {
                complete.invoke(updater, true, false, null);
            }
        }
        JSONArray received = new JSONArray();
        if (blockRename) {
            result.put("source_regular_after", Files.isRegularFile(from))
                    .put("target_directory_after", Files.isDirectory(to))
                    .put("marker_after", Files.isRegularFile(marker));
        }
        if (readCache != null) result.put("cache_after", cacheCounts(readCache));
        if (deliverReaderLog) result.put("delivery", deliverCache(loader, readCache));
        for (int i = before; i < events.length(); i++) received.put(events.get(i));
        return result.put("source_absent_after", Files.notExists(from))
                .put("target_absent_after", Files.notExists(to)).put("events", received);
    }

    @Override public void onStart() {
        Bundle report = new Bundle();
        try {
            if (candidateContext != null && (missingSource
                    || !(candidateContext.equals("control") || candidateContext.equals("reader"))))
                throw new IllegalArgumentException("expected one candidate context or missingSource");
            if (queuedFailure && !missingSource && !"reader".equals(candidateContext))
                throw new IllegalArgumentException("queuedFailure requires a failure input");
            if (captureReaderLog && !queuedFailure)
                throw new IllegalArgumentException("captureReaderLog requires queuedFailure");
            if (deliverReaderLog && !captureReaderLog)
                throw new IllegalArgumentException("deliverReaderLog requires captureReaderLog");
            if (blockRename && (!"reader".equals(candidateContext) || queuedFailure))
                throw new IllegalArgumentException("blockRename requires a direct reader-context candidate");
            if (timeDirect && (queuedFailure || (!missingSource && candidateContext == null)))
                throw new IllegalArgumentException("timeDirect requires a direct completion input");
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
            if (missingSource || candidateContext != null) {
                Class<?> log = loader.loadClass("com.service.middleware.applog.ApplogService");
                Object listener = Proxy.newProxyInstance(loader, new Class<?>[]{log}, (obj, method, args) -> {
                    long receivedNanos = queuedFailure ? SystemClock.elapsedRealtimeNanos() : 0;
                    if (!method.getName().equals("onEvent") || args.length != 7)
                        throw new UnsupportedOperationException(method.getName());
                    JSONObject data = (JSONObject) args[6];
                    JSONObject observed = new JSONObject();
                    for (String key : new String[]{"success", "wrong_apk", "apk_package", "errorMsg",
                            "package_download_state", "fail_reason_download", "status", "error_msg"}) {
                        if (data.has(key)) observed.put(key, data.get(key));
                    }
                    JSONObject event = new JSONObject().put("event", args[2]).put("label", args[3]).put("data", observed);
                    if (queuedFailure) {
                        boolean completionTask = false;
                        for (StackTraceElement frame : Thread.currentThread().getStackTrace())
                            if (frame.getClassName().equals("com.ss.android.update.a0$j")
                                    && frame.getMethodName().equals("run")) completionTask = true;
                        event.put("received_ns", receivedNanos)
                                .put("tid", Process.myTid()).put("thread", Thread.currentThread().getName())
                                .put("completion_task", completionTask);
                    }
                    events.put(event);
                    if (queuedFailure && "test_invitation_download".equals(args[2]) && "fail".equals(observed.optString("status")))
                        failureReported.countDown();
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
            if (missingSource || candidateContext != null)
                result.put("completion", checkCompletion(app, loader, type, updater, source, target, events));
            report.putString("result", result.toString());
            finish(Activity.RESULT_OK, report);
        } catch (Exception | LinkageError e) {
            report.putString("error", android.util.Log.getStackTraceString(e));
            finish(Activity.RESULT_CANCELED, report);
        }
    }
}
