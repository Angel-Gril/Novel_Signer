import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Process;
import android.os.SystemClock;
import java.lang.reflect.Method;

/** Run three read-only package queries from a known thread on API 33. */
public final class ObservePackageInfoBinder {
    public static void main(String[] args) throws Exception {
        Object service = Class.forName("android.app.ActivityThread").getMethod("getPackageManager").invoke(null);
        Method query = Class.forName("android.content.pm.IPackageManager")
                .getMethod("getPackageInfo", String.class, long.class, int.class);
        System.out.println("tid=" + Process.myTid());
        for (int i = 0; i < 3; i++) {
            long begin = SystemClock.elapsedRealtimeNanos();
            PackageInfo result = (PackageInfo) query.invoke(service, "com.dragon.read",
                    (long) PackageManager.GET_SIGNATURES, 0);
            long end = SystemClock.elapsedRealtimeNanos();
            if (result == null || result.getLongVersionCode() != 72532) {
                throw new IllegalStateException("unexpected installed reader version");
            }
            System.out.println("query=" + begin + "," + end);
        }
    }
}
