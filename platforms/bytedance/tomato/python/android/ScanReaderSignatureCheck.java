import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import java.io.BufferedInputStream;
import java.util.Set;
import java.util.zip.ZipFile;

/** Inspect the installed sample's updater signature comparison and its callers. */
public final class ScanReaderSignatureCheck {
    private static final String UTILITY = "Lcom/bytedance/common/utility/g;";
    private static final String UPDATER = "Lcom/ss/android/update/a0;";
    private static final String COMPARE = UTILITY + "->c(Landroid/content/Context;Ljava/lang/String;)Z";
    private static final Set<String> METHODS = Set.of(
            UTILITY + "->c(Landroid/content/Context;Ljava/lang/String;)Z",
            UTILITY + "->d(Landroid/content/Context;Ljava/lang/String;)[Landroid/content/pm/Signature;",
            UTILITY + "->f(Landroid/content/Context;)[Landroid/content/pm/Signature;",
            UPDATER + "->S(ZZLcom/ss/android/update/x$b;)V");

    public static void main(String[] args) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("expected one APK path");
        boolean foundComparison = false;
        boolean foundArchiveReader = false;
        boolean foundInstalledReader = false;
        int callSites = 0;
        try (ZipFile apk = new ZipFile(args[0])) {
            for (var entries = apk.entries(); entries.hasMoreElements();) {
                var entry = entries.nextElement();
                if (!entry.getName().matches("classes(?:[2-9]|[1-9][0-9]+)?\\.dex")) continue;
                try (var input = new BufferedInputStream(apk.getInputStream(entry))) {
                    var dex = DexBackedDexFile.fromInputStream(null, input);
                    for (var cls : dex.getClasses()) {
                        if (!cls.getType().equals(UTILITY) && !cls.getType().equals(UPDATER)) continue;
                        for (var method : cls.getMethods()) {
                            String definition = method.toString();
                            var body = method.getImplementation();
                            if (body == null) continue;
                            if (METHODS.contains(definition)) {
                                System.out.println("METHOD " + entry.getName() + " " + definition);
                                int address = 0;
                                for (var instruction : body.getInstructions()) {
                                    String reference = instruction instanceof ReferenceInstruction ref
                                            ? " " + ref.getReference() : "";
                                    String literal = instruction instanceof NarrowLiteralInstruction value
                                            ? " literal=" + value.getNarrowLiteral() : "";
                                    System.out.printf("  %04x %s%s%s%n", address, instruction.getOpcode(),
                                            reference, literal);
                                    address += instruction.getCodeUnits();
                                }
                                foundComparison |= definition.equals(COMPARE);
                                foundArchiveReader |= definition.startsWith(UTILITY + "->d(");
                                foundInstalledReader |= definition.startsWith(UTILITY + "->f(");
                            }
                            if (!definition.startsWith(UPDATER + "->S(")) continue;
                            int address = 0;
                            for (var instruction : body.getInstructions()) {
                                if (instruction instanceof ReferenceInstruction reference
                                        && COMPARE.equals(reference.getReference().toString())) {
                                    System.out.printf("CALL %s %s +%04x %s%n", entry.getName(), definition,
                                            address, reference.getReference());
                                    callSites++;
                                }
                                address += instruction.getCodeUnits();
                            }
                        }
                    }
                }
            }
        }
        System.out.printf("SUMMARY compare=%s archive_reader=%s installed_reader=%s updater_calls=%d%n",
                foundComparison, foundArchiveReader, foundInstalledReader, callSites);
        if (!foundComparison || !foundArchiveReader || !foundInstalledReader || callSites != 1) {
            throw new IllegalStateException("signature gate inventory was incomplete");
        }
    }
}
