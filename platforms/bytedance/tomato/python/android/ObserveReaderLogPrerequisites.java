import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;
import android.os.Looper;
import android.os.Process;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

/** Observe the installed sample's initial logging conditions in a fresh app_process. */
public final class ObserveReaderLogPrerequisites {
    private static final class ReadObserved extends RuntimeException {}

    private static final class PreferenceObserver extends ContextWrapper {
        int reads;

        PreferenceObserver() {
            super(null);
        }

        @Override public SharedPreferences getSharedPreferences(String name, int mode) {
            if (!"ttnet_debug_setting".equals(name) || mode != Context.MODE_PRIVATE) {
                throw new IllegalStateException("unexpected preference request");
            }
            reads++;
            throw new ReadObserved();
        }
    }

    public static void main(String[] args) throws Exception {
        Looper.prepareMainLooper();
        Class.forName("android.app.ActivityThread").getMethod("systemMain").invoke(null);
        Class<?> build = Class.forName("com.dragon.read.util.DebugManager");
        boolean official = (Boolean) build.getMethod("isOfficialBuild").invoke(null);
        boolean debug = (Boolean) build.getMethod("isDebugBuild").invoke(null);
        System.out.println("official_build=" + official);
        System.out.println("debug_build=" + debug);
        Class<?> tt = Class.forName("com.bytedance.ttnet.TTNetInit");
        String env = ((Enum<?>) tt.getMethod("getEnv").invoke(null)).name();
        System.out.println("ttnet_env=" + env);
        if (!"RELEASE".equals(env)) throw new IllegalStateException("unexpected initial TTNet environment");

        PreferenceObserver observer = new PreferenceObserver();
        Class<?> logger = Class.forName("com.bytedance.common.utility.Logger");
        Method level = logger.getMethod("getLogLevel");
        int before = (Integer) level.invoke(null);
        System.out.println("level_before=" + before);
        Class.forName("i81.a").getMethod("b", Context.class).invoke(null, observer);
        int entryReads = observer.reads;
        int after = (Integer) level.invoke(null);
        System.out.println("entry_reads=" + entryReads);
        System.out.println("level_after=" + after);
        try {
            Class.forName("i81.b").getMethod("b", Context.class).invoke(null, observer);
            throw new IllegalStateException("control did not reach preference observer");
        } catch (InvocationTargetException error) {
            if (!(error.getCause() instanceof ReadObserved)) throw error;
        }
        System.out.println("total_reads=" + observer.reads);
        System.out.println("pid=" + Process.myPid());
        if (!official || debug || before != 4 || after != before || entryReads != 0 || observer.reads != 1) {
            throw new IllegalStateException("unexpected logging prerequisites or control result");
        }
        System.out.flush();
        System.exit(0);
    }
}
