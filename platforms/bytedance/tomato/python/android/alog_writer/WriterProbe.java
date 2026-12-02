package local.reader.writerprobe;

import android.app.Activity;
import android.app.Application;
import android.app.Instrumentation;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.Bundle;
import android.os.Process;
import android.util.Log;
import dalvik.system.PathClassLoader;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.UUID;

/** Compare Android logcat with the sample's default ALog backend in this app's process. */
public final class WriterProbe extends Instrumentation {
    private static final String TAG = "ReaderWriterProbe";

    @Override public void onCreate(Bundle args) {
        super.onCreate(args);
        start();
    }

    @Override public void onStart() {
        Bundle report = new Bundle();
        try {
            Application app = (Application) getTargetContext().getApplicationContext();
            ApplicationInfo reader = app.getPackageManager().getApplicationInfo("com.dragon.read", 0);
            ClassLoader loader = new PathClassLoader(reader.sourceDir, app.getApplicationInfo().nativeLibraryDir,
                    app.getClassLoader());
            loader.loadClass("com.dragon.read.app.App").getMethod("provideApplication", Application.class)
                    .invoke(null, app);
            Class<?> factory = loader.loadClass("com.dragon.read.component.base.NsBaseDependImpl");
            Object writer = factory.getMethod("getALog").invoke(factory.getConstructor().newInstance());
            Class<?> writerType = writer.getClass();
            Method write = writerType.getMethod("a", int.class, String.class, String.class);
            Method ready = writerType.getMethod("b");
            Class<?> alog = loader.loadClass("com.ss.android.agilelogger.ALog");
            Class<?> builderType = loader.loadClass("com.ss.android.agilelogger.ALogConfig$Builder");
            Object builder = builderType.getConstructor(Context.class).newInstance(app);
            builderType.getMethod("setLogDirPath", String.class).invoke(builder, app.getDir("logs", 0).getPath());
            builderType.getMethod("setBufferDirPath", String.class).invoke(builder, app.getDir("buffer", 0).getPath());
            builderType.getMethod("setLevel", int.class).invoke(builder, Log.VERBOSE);
            Object config = builderType.getMethod("build").invoke(builder);
            report.putBoolean("ready_before", (boolean) ready.invoke(writer));
            alog.getMethod("init", config.getClass()).invoke(null, config);
            if (!(boolean) ready.invoke(writer)) throw new IllegalStateException("ALog failed to initialize");
            String run = UUID.randomUUID().toString().substring(0, 8);
            Field debug = alog.getDeclaredField("sDebug");
            debug.setAccessible(true);
            report.putBoolean("debug_initial", debug.getBoolean(null));
            Method setDebug = alog.getMethod("setDebug", boolean.class);
            Method flush = alog.getMethod("syncFlush");
            for (int i = 0; i < 3; i++) {
                boolean enabled = i == 1;
                setDebug.invoke(null, enabled);
                if (debug.getBoolean(null) != enabled || !(boolean) ready.invoke(writer))
                    throw new IllegalStateException("unexpected logger state");
                if (!(boolean) alog.getMethod("checkPrioAndTag", int.class, String.class)
                        .invoke(null, Log.ERROR, "UpdateHelper")) throw new IllegalStateException("test tag filtered");
                String marker = run + "-" + i;
                Log.e(TAG, "before " + marker);
                write.invoke(writer, Log.ERROR, "UpdateHelper", "sign check error");
                flush.invoke(null);
                Log.e(TAG, "after " + marker);
            }
            report.putString("run", run);
            report.putString("writer", writerType.getName());
            report.putInt("pid", Process.myPid());
            report.putInt("tid", Process.myTid());
            finish(Activity.RESULT_OK, report);
        } catch (Exception | LinkageError error) {
            report.putString("error", Log.getStackTraceString(error));
            finish(Activity.RESULT_CANCELED, report);
        }
    }
}
