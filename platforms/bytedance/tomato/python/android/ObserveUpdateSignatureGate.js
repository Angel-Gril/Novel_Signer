/* Observe the original archive-signature result and updater error fields. */
Java.perform(() => {
  const Clock = Java.use('android.os.SystemClock');
  const ProcessInfo = Java.use('android.os.Process');
  const Gate = Java.use('com.bytedance.common.utility.g');
  const compare = Gate.c.overload('android.content.Context', 'java.lang.String');

  compare.implementation = function (context, filePath) {
    const path = filePath.toString();
    const packageName = context.getPackageName().toString();
    if (packageName !== 'com.dragon.read' || !path.endsWith('/update.apk.part')) {
      return compare.call(this, context, filePath);
    }

    const identity = {
      pid: ProcessInfo.myPid(),
      tid: ProcessInfo.myTid(),
      package: packageName,
      basename: path.substring(path.lastIndexOf('/') + 1),
      entered_ns: String(Clock.elapsedRealtimeNanos())
    };
    send(Object.assign({ kind: 'signature-check-enter' }, identity));
    try {
      const result = compare.call(this, context, filePath);
      send(Object.assign({}, identity, {
        kind: 'signature-check-return',
        result: !!result,
        elapsed_ns: String(Clock.elapsedRealtimeNanos())
      }));
      return result;
    } catch (error) {
      send(Object.assign({}, identity, {
        kind: 'signature-check-throw',
        error: String(error),
        elapsed_ns: String(Clock.elapsedRealtimeNanos())
      }));
      throw error;
    }
  };

  const Updater = Java.use('com.ss.android.update.a0');
  const putField = Updater.f1.overload(
    'org.json.JSONObject', 'java.lang.String', 'java.lang.Object');
  putField.implementation = function (data, key, value) {
    if (key.toString() !== 'errorMsg') {
      return putField.call(this, data, key, value);
    }
    const result = putField.call(this, data, key, value);
    send({
      kind: 'update-error-field',
      pid: ProcessInfo.myPid(),
      tid: ProcessInfo.myTid(),
      elapsed_ns: String(Clock.elapsedRealtimeNanos()),
      key: key.toString(),
      value: value === null ? null : value.toString()
    });
    return result;
  };

  const Logger = Java.use('com.bytedance.common.utility.Logger');
  const error = Logger.e.overload('java.lang.String', 'java.lang.String');
  error.implementation = function (tag, message) {
    if (tag.toString() !== 'UpdateHelper' || message.toString() !== 'sign check error') {
      return error.call(this, tag, message);
    }
    send({
      kind: 'update-helper-sign-error',
      pid: ProcessInfo.myPid(),
      tid: ProcessInfo.myTid(),
      elapsed_ns: String(Clock.elapsedRealtimeNanos()),
      tag: tag.toString(),
      message: message.toString()
    });
    return error.call(this, tag, message);
  };

  send({
    kind: 'observer-ready',
    pid: ProcessInfo.myPid(),
    gate_overload_count: Gate.c.overloads.length,
    error_field_overload_count: Updater.f1.overloads.length
  });
});
