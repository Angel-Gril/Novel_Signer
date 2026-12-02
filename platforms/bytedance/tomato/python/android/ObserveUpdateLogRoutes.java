import android.util.Log;
import java.lang.reflect.Method;
import java.util.List;

/** Exercise the installed utility logger in a separate shell process. */
public final class ObserveUpdateLogRoutes {
    private static final String TAG = "UpdateLogControl";

    private static void emit(Method error, Method warning, String phase) throws Exception {
        Log.w(TAG, phase + " direct warning");
        warning.invoke(null, TAG, phase + " utility warning");
        Log.e(TAG, phase + " direct error");
        error.invoke(null, TAG, phase + " utility error");
        Log.i(TAG, phase + " completed");
    }

    private static void reportCachedMessages(String phase) throws Exception {
        Class<?> wrapper = Class.forName("com.dragon.read.base.util.LogWrapper");
        Method cache = wrapper.getDeclaredMethod("getCachedLogRecordByBiz", String.class);
        cache.setAccessible(true);
        List<?> records = (List<?>) cache.invoke(null, "default");
        for (Object record : records) {
            Class<?> type = record.getClass();
            if (!TAG.equals(type.getField("tag").get(record))) continue;
            String message = (String) type.getField("msg").get(record);
            if (!"registered utility warning".equals(message) && !"registered utility error".equals(message)) continue;
            System.out.println(phase + " cached_level=" + type.getField("level").getInt(record)
                    + " message=" + message);
        }
        System.out.println(phase + " cache_checked");
    }

    public static void main(String[] args) throws Exception {
        boolean readerHandler = args.length == 1 && "--reader-handler".equals(args[0]);
        if (args.length != 0 && !readerHandler) throw new IllegalArgumentException("expected [--reader-handler]");
        Class<?> logger = Class.forName("com.bytedance.common.utility.Logger");
        Method error = logger.getMethod("e", String.class, String.class);
        Method warning = logger.getMethod("w", String.class, String.class);
        Method setLevel = logger.getMethod("setLogLevel", int.class);
        Method getLevel = logger.getMethod("getLogLevel");
        int initial = (int) getLevel.invoke(null);
        System.out.println("pid=" + android.os.Process.myPid() + " initial_level=" + initial);
        emit(error, warning, "initial");
        if (readerHandler) {
            Class<?> handler = Class.forName("uj2.k");
            logger.getMethod("registerLogHandler", handler.getSuperclass()).invoke(null,
                    handler.getDeclaredConstructor().newInstance());
            System.out.println("registered_level=" + getLevel.invoke(null));
            reportCachedMessages("before_emit");
            emit(error, warning, "registered");
            reportCachedMessages("after_emit");
            return;
        }
        try {
            setLevel.invoke(null, Log.ASSERT);
            if ((int) getLevel.invoke(null) != Log.ASSERT) throw new IllegalStateException("level not applied");
            emit(error, warning, "filtered");
        } finally {
            setLevel.invoke(null, initial);
        }
        emit(error, warning, "restored");
    }
}
