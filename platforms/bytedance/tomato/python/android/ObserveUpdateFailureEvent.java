import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import org.json.JSONObject;

/** Capture onEvent arguments from the installed update library in a standalone process. */
public final class ObserveUpdateFailureEvent {
    private static final String STATE = "package_download_state";
    private static final String REASON = "fail_reason_download";

    public static void main(String[] args) throws Exception {
        if (args.length != 0) throw new IllegalArgumentException("expected no arguments");
        Class<?> service = Class.forName("com.service.middleware.applog.ApplogService");
        Class<?> registry = Class.forName("com.bytedance.news.common.service.manager.ServiceManager");
        List<JSONObject> events = new ArrayList<>();
        Object receiver = Proxy.newProxyInstance(service.getClassLoader(), new Class<?>[]{service},
                (proxy, method, values) -> {
                    if (!method.getName().equals("onEvent") || values.length != 7
                            || !"event_v3".equals(values[1]) || !"test_package_download_state".equals(values[2])
                            || !(values[6] instanceof JSONObject))
                        throw new IllegalStateException("unexpected event call: " + method.getName());
                    events.add(new JSONObject(((JSONObject) values[6]).toString()));
                    return null;
                });
        registry.getMethod("registerService", Class.class, Object.class).invoke(null, service, receiver);
        if (registry.getMethod("getService", Class.class).invoke(null, service) != receiver)
            throw new IllegalStateException("local receiver unavailable");
        Method report = Class.forName("com.ss.android.update.y").getDeclaredMethod("g", String.class);
        report.setAccessible(true);
        for (String reason : new String[]{"", "sign check error", null, "fixture error"}) {
            int before = events.size();
            report.invoke(null, (Object) reason);
            if (events.size() != before + 1) throw new IllegalStateException("expected one event per call");
            JSONObject data = events.get(before);
            boolean failed = reason != null && !reason.isEmpty();
            if (data.getInt(STATE) != (failed ? 0 : 1) || data.has(REASON) != failed
                    || (failed && !reason.equals(data.getString(REASON)))
                    || data.getInt("scene_id") != 1 || data.getInt("_event_v3") != 1)
                throw new IllegalStateException("unexpected download state");
            System.out.println(new JSONObject().put("input", reason == null ? JSONObject.NULL : reason)
                    .put("event", "test_package_download_state").put("data", data));
        }
    }
}
