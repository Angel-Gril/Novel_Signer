import com.android.apksig.ApkVerifier;
import com.android.apksig.SigningCertificateLineage;
import com.android.apksig.SigningCertificateLineage.SignerCapabilities;
import com.android.apksig.apk.ApkFormatException;
import com.android.apksig.apk.ApkUtils;
import com.android.apksig.util.DataSource;
import com.android.apksig.util.DataSources;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.function.Predicate;

/** Read-only inspection using the apksig library in Build Tools' apksigner.jar. */
public class ReadApkSignerHistory {
    private static final int UPDATE_API = 33;

    private record Identity(String packageName, List<X509Certificate> current,
            SigningCertificateLineage lineage) {
        boolean grants(X509Certificate ancestor, Predicate<SignerCapabilities> capability) {
            return lineage != null && lineage.isCertificateInLineage(ancestor)
                    && capability.test(lineage.getSignerCapabilities(ancestor));
        }
    }

    // apksig can return signers for later platform versions in the same verified block.
    private static ApkVerifier.Result.V3SchemeSignerInfo releaseSigner(
            List<ApkVerifier.Result.V3SchemeSignerInfo> signers) {
        ApkVerifier.Result.V3SchemeSignerInfo selected = null;
        for (var signer : signers) {
            if (signer.getMinSdkVersion() <= UPDATE_API && UPDATE_API <= signer.getMaxSdkVersion()
                    && !(signer.getMinSdkVersion() == UPDATE_API && signer.getRotationTargetsDevRelease())) {
                if (selected != null) {
                    throw new UnsupportedOperationException("ambiguous v3 signer for API 33");
                }
                selected = signer;
            }
        }
        return selected;
    }

    private static Identity readIdentity(Path path) throws Exception {
        try (FileChannel file = FileChannel.open(path)) {
            DataSource data = DataSources.asDataSource(file);
            ApkVerifier.Result result = new ApkVerifier.Builder(data).setMinCheckedPlatformVersion(UPDATE_API)
                    .setMaxCheckedPlatformVersion(UPDATE_API).build().verify();
            if (!result.isVerified()) {
                throw new ApkFormatException("signature verification failed: " + result.getAllErrors());
            }
            String pkg = ApkUtils.getPackageNameFromBinaryAndroidManifest(ApkUtils.getAndroidManifest(data));
            if (pkg == null || pkg.isBlank()) {
                throw new ApkFormatException("missing manifest package name");
            }
            if (result.isVerifiedUsingV31Scheme() || result.isVerifiedUsingV3Scheme()) {
                var signer = result.isVerifiedUsingV31Scheme() ? releaseSigner(result.getV31SchemeSigners()) : null;
                if (signer == null && result.isVerifiedUsingV3Scheme()) {
                    signer = releaseSigner(result.getV3SchemeSigners());
                }
                if (signer == null) {
                    throw new UnsupportedOperationException("no verified v3 signer selected for API 33");
                }
                return new Identity(pkg, List.of(signer.getCertificate()), signer.getSigningCertificateLineage());
            }
            if (result.getSignerCertificates().isEmpty()) {
                throw new UnsupportedOperationException("empty signer set");
            }
            return new Identity(pkg, result.getSignerCertificates(), null);
        }
    }

    private static int compareUpdate(String[] args) {
        if (args.length != 3) {
            System.err.println("Usage: --compare-update INSTALLED.apk CANDIDATE.apk");
            return 2;
        }
        String role = "installed";
        try {
            Identity installed = readIdentity(Path.of(args[1]));
            role = "candidate";
            Identity candidate = readIdentity(Path.of(args[2]));
            System.out.printf("api=%d installed_package=%s candidate_package=%s installed_signers=%s candidate_signers=%s%n",
                    UPDATE_API, installed.packageName, candidate.packageName,
                    fingerprints(installed.current), fingerprints(candidate.current));
            if (!installed.packageName.equals(candidate.packageName)) {
                System.out.println("verdict=not_applicable reason=different_package");
                return 2;
            }
            String match = null;
            if (installed.current.size() == candidate.current.size()
                    && new HashSet<>(installed.current).equals(new HashSet<>(candidate.current))) {
                match = "same_current_signers";
            } else if (installed.current.size() == 1 && candidate.current.size() == 1) {
                if (candidate.grants(installed.current.get(0), SignerCapabilities::hasInstalledData)) {
                    match = "candidate_grants_installed_data";
                } else if (installed.grants(candidate.current.get(0), SignerCapabilities::hasRollback)) {
                    match = "installed_grants_rollback";
                }
            }
            if (match == null) {
                System.out.println("verdict=incompatible reason=no_signer_match_or_grant");
                return 1;
            }
            System.out.println("verdict=compatible reason=" + match);
            return 0;
        } catch (ApkFormatException e) {
            System.err.printf("verdict=invalid_apk input=%s detail=%s%n", role, e.getMessage());
        } catch (IOException e) {
            System.err.printf("verdict=input_error input=%s detail=%s%n", role, e.getMessage());
        } catch (Exception e) {
            System.err.printf("verdict=undetermined input=%s detail=%s%n", role, e);
        }
        return 2;
    }

    private static String fingerprints(List<X509Certificate> certificates) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        List<String> fingerprints = new ArrayList<>();
        for (X509Certificate cert : certificates) {
            fingerprints.add(HexFormat.of().formatHex(digest.digest(cert.getEncoded())));
        }
        return String.join(",", fingerprints);
    }

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && args[0].equals("--compare-update")) {
            System.exit(compareUpdate(args));
        }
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
