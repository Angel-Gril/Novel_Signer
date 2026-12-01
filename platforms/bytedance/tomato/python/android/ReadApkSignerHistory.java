import com.android.apksig.ApkVerifier;
import com.android.apksig.SigningCertificateLineage;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/** Read-only inspection using the apksig library in Build Tools' apksigner.jar. */
public class ReadApkSignerHistory {
    private static String fingerprints(List<X509Certificate> certificates) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        List<String> fingerprints = new ArrayList<>();
        for (X509Certificate cert : certificates) {
            fingerprints.add(HexFormat.of().formatHex(digest.digest(cert.getEncoded())));
        }
        return String.join(",", fingerprints);
    }

    public static void main(String[] args) throws Exception {
        boolean installedData = args.length > 0 && args[0].equals("--installed-data");
        int firstPath = installedData ? 1 : 0;
        if (firstPath == args.length) {
            throw new IllegalArgumentException("Expected [--installed-data] APK_PATH...");
        }
        for (int i = firstPath; i < args.length; i++) {
            Path apk = Path.of(args[i]);
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (InputStream input = new DigestInputStream(Files.newInputStream(apk), digest)) {
                input.transferTo(OutputStream.nullOutputStream());
            }
            String apkHash = HexFormat.of().formatHex(digest.digest());
            for (int api : new int[]{27, 28, 33}) {
                ApkVerifier.Result result = new ApkVerifier.Builder(apk.toFile())
                        .setMinCheckedPlatformVersion(api)
                        .setMaxCheckedPlatformVersion(api)
                        .build().verify();
                if (!result.isVerified()) {
                    throw new IllegalStateException("Verification failed for " + apkHash
                            + " on API " + api + ": " + result.getAllErrors());
                }
                SigningCertificateLineage history = result.getSigningCertificateLineage();
                System.out.printf("apk=%s api=%d v2=%b v3=%b v31=%b signer=%s lineage=%s%n",
                        apkHash, api, result.isVerifiedUsingV2Scheme(), result.isVerifiedUsingV3Scheme(),
                        result.isVerifiedUsingV31Scheme(), fingerprints(result.getSignerCertificates()),
                        history == null ? "none" : fingerprints(history.getCertificatesInLineage()));
                if (installedData && history != null) {
                    List<X509Certificate> certificates = history.getCertificatesInLineage();
                    // Only ancestors have delegated capabilities relevant to an update.
                    for (X509Certificate ancestor : certificates.subList(0, certificates.size() - 1)) {
                        System.out.printf("apk=%s api=%d ancestor=%s installed_data=%b%n",
                                apkHash, api, fingerprints(List.of(ancestor)),
                                history.getSignerCapabilities(ancestor).hasInstalledData());
                    }
                }
            }
        }
    }
}
