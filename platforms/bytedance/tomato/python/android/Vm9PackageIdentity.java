import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.os.Looper;
import java.io.FileInputStream;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.LinkedHashSet;
import org.json.JSONArray;
import org.json.JSONObject;

/** Read installed package or archive identity through Android's package manager as shell. */
public final class Vm9PackageIdentity {
    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder();
        for (byte value : bytes) out.append(String.format("%02x", value & 255));
        return out.toString();
    }

    private static JSONArray signatures(Signature[] signatures) throws Exception {
        JSONArray rows = new JSONArray();
        if (signatures == null) return rows;
        for (Signature signature : signatures) {
            byte[] der = signature.toByteArray();
            JSONObject row = new JSONObject();
            row.put("length", der.length);
            row.put("sha256", hex(MessageDigest.getInstance("SHA-256").digest(der)));
            rows.put(row);
        }
        return rows;
    }

    private static String apkDigest(String path) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (FileInputStream input = new FileInputStream(path)) {
            byte[] buffer = new byte[65536];
            int count;
            while ((count = input.read(buffer)) != -1) digest.update(buffer, 0, count);
        }
        return hex(digest.digest());
    }

    private static Object archiveInfo(PackageManager manager, String path, int flags) throws Exception {
        PackageInfo info = manager.getPackageArchiveInfo(path, flags);
        if (info == null) return JSONObject.NULL;
        JSONObject row = new JSONObject();
        row.put("package", info.packageName);
        row.put("version_name", info.versionName);
        row.put("version_code", Build.VERSION.SDK_INT >= 28 ? info.getLongVersionCode() : info.versionCode);
        if (flags == PackageManager.GET_SIGNATURES) {
            row.put("legacy_signatures", signatures(info.signatures));
        } else if (Build.VERSION.SDK_INT >= 28 && flags == PackageManager.GET_SIGNING_CERTIFICATES) {
            row.put("current_signers", signatures(info.signingInfo == null ? null : info.signingInfo.getApkContentsSigners()));
            row.put("signing_history", signatures(info.signingInfo == null ? null : info.signingInfo.getSigningCertificateHistory()));
        }
        return row;
    }

    private static JSONObject compareSigning(Context context, String pkg, String path) throws Exception {
        PackageManager manager = context.getPackageManager();
        PackageInfo installed = manager.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES);
        PackageInfo archive = manager.getPackageArchiveInfo(path, PackageManager.GET_SIGNING_CERTIFICATES);
        PackageInfo installedLegacy = manager.getPackageInfo(pkg, PackageManager.GET_SIGNATURES);
        PackageInfo archiveLegacy = manager.getPackageArchiveInfo(path, PackageManager.GET_SIGNATURES);
        if (archive == null || archiveLegacy == null || !pkg.equals(archive.packageName)
                || !pkg.equals(archiveLegacy.packageName) || archive.signingInfo == null || installed.signingInfo == null) {
            throw new IllegalStateException("package signing identity unavailable");
        }
        Signature[] installedCurrent = installed.signingInfo.getApkContentsSigners();
        Signature[] archiveCurrent = archive.signingInfo.getApkContentsSigners();
        Signature[] archiveHistory = archive.signingInfo.getSigningCertificateHistory();
        LinkedHashSet<Signature> certificates = new LinkedHashSet<>(Arrays.asList(installedCurrent));
        certificates.addAll(Arrays.asList(archiveCurrent));
        if (archiveHistory != null) certificates.addAll(Arrays.asList(archiveHistory));
        JSONObject recognized = new JSONObject();
        for (Signature cert : certificates) {
            byte[] der = cert.toByteArray();
            byte[] sha = MessageDigest.getInstance("SHA-256").digest(der);
            JSONObject checks = new JSONObject();
            checks.put("raw_x509", manager.hasSigningCertificate(pkg, der, PackageManager.CERT_INPUT_RAW_X509));
            checks.put("sha256", manager.hasSigningCertificate(pkg, sha, PackageManager.CERT_INPUT_SHA256));
            recognized.put(hex(sha), checks);
        }
        JSONObject result = new JSONObject();
        result.put("installed_legacy", signatures(installedLegacy.signatures));
        result.put("archive_legacy", signatures(archiveLegacy.signatures));
        result.put("installed_current", signatures(installedCurrent));
        result.put("archive_current", signatures(archiveCurrent));
        result.put("archive_history", archiveHistory == null ? JSONObject.NULL : signatures(archiveHistory));
        result.put("recognized_by_installed_package", recognized);
        return result;
    }

    private static void probe(String[] args) throws Exception {
        boolean archive = args.length == 2 && args[0].equals("--archive") && args[1].startsWith("/");
        boolean signing = args.length == 2 && args[0].equals("--signing-contexts") && args[1].startsWith("/");
        if (!archive && !signing && (args.length != 1 || !args[0].matches("(?:android|[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+)"))) {
            throw new IllegalArgumentException("expected a package name, --archive DEVICE_PATH or --signing-contexts DEVICE_PATH");
        }
        Looper.prepareMainLooper();
        Class<?> activityThread = Class.forName("android.app.ActivityThread");
        Object thread = activityThread.getMethod("systemMain").invoke(null);
        Context context = (Context) activityThread.getMethod("getSystemContext").invoke(thread);
        PackageManager manager = context.getPackageManager();
        if (signing) {
            if (Build.VERSION.SDK_INT < 28) throw new IllegalStateException("requires Android API 28 or newer");
            PackageInfo info = manager.getPackageArchiveInfo(args[1], 0);
            if (info == null) throw new IllegalArgumentException("archive metadata unavailable");
            String pkg = info.packageName;
            PackageInfo installed = manager.getPackageInfo(pkg, 0);
            Context packageContext = context.createPackageContext(pkg, 0);
            JSONObject result = new JSONObject();
            result.put("event", "signing_contexts");
            result.put("package", pkg);
            result.put("sdk", Build.VERSION.SDK_INT);
            result.put("archive_version", info.versionName);
            result.put("installed_version", installed.versionName);
            result.put("apk_sha256", apkDigest(args[1]));
            result.put("installed_sha256", apkDigest(installed.applicationInfo.sourceDir));
            result.put("system_context_name", context.getPackageName());
            result.put("package_context_name", packageContext.getPackageName());
            result.put("system_context", compareSigning(context, pkg, args[1]));
            result.put("package_context", compareSigning(packageContext, pkg, args[1]));
            System.out.println(result.toString());
            return;
        }
        if (archive) {
            JSONObject result = new JSONObject();
            result.put("event", "archive_identity");
            result.put("sdk", Build.VERSION.SDK_INT);
            result.put("apk_sha256", apkDigest(args[1]));
            result.put("metadata", archiveInfo(manager, args[1], 0));
            result.put("legacy", archiveInfo(manager, args[1], PackageManager.GET_SIGNATURES));
            if (Build.VERSION.SDK_INT >= 28) {
                result.put("modern", archiveInfo(manager, args[1], PackageManager.GET_SIGNING_CERTIFICATES));
            }
            System.out.println(result.toString());
            return;
        }
        PackageInfo legacy = manager.getPackageInfo(args[0], PackageManager.GET_SIGNATURES);
        JSONObject result = new JSONObject();
        result.put("event", "package_identity");
        result.put("package", legacy.packageName);
        result.put("sdk", Build.VERSION.SDK_INT);
        result.put("version_code", Build.VERSION.SDK_INT >= 28 ? legacy.getLongVersionCode() : legacy.versionCode);
        result.put("version_name", legacy.versionName);
        result.put("debuggable", (legacy.applicationInfo.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0);
        result.put("apk_sha256", apkDigest(legacy.applicationInfo.sourceDir));
        result.put("legacy_signatures", signatures(legacy.signatures));
        if (Build.VERSION.SDK_INT >= 28) {
            PackageInfo modern = manager.getPackageInfo(args[0], PackageManager.GET_SIGNING_CERTIFICATES);
            result.put("current_signers", signatures(modern.signingInfo.getApkContentsSigners()));
            result.put("signing_history", signatures(modern.signingInfo.getSigningCertificateHistory()));
        }
        result.put("target_process_instrumented", false);
        System.out.println(result.toString());
    }

    public static void main(String[] args) throws Exception {
        int status = 0;
        try {
            probe(args);
        } catch (Exception error) {
            Throwable cause = error;
            while (cause.getCause() != null) cause = cause.getCause();
            JSONObject result = new JSONObject();
            result.put("event", "package_identity_error");
            result.put("error_class", cause.getClass().getName());
            System.err.println(result.toString());
            status = 1;
        }
        // ActivityThread creates system threads; this shell helper must not keep running.
        System.exit(status);
    }
}
