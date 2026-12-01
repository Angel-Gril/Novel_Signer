import android.util.Log;
import java.lang.reflect.Method;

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

    public static void main(String[] args) throws Exception {
        Class<?> logger = Class.forName("com.bytedance.common.utility.Logger");
        Method error = logger.getMethod("e", String.class, String.class);
        Method warning = logger.getMethod("w", String.class, String.class);
        Method setLevel = logger.getMethod("setLogLevel", int.class);
        Method getLevel = logger.getMethod("getLogLevel");
        int initial = (int) getLevel.invoke(null);
        System.out.println("pid=" + android.os.Process.myPid() + " initial_level=" + initial);
        emit(error, warning, "initial");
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
